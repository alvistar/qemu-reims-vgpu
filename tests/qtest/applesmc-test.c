/*
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * QTest testcase for the Apple SMC device
 *
 * Copyright (c) 2026 Alessandro Viganò
 *
 * Exercises the port-mapped command protocol: key read, key enumeration by
 * index, and key-info lookup.
 *
 * Command framing is not uniform, and the difference is what this file exists
 * to pin. READ_CMD takes four key bytes plus a fifth write carrying the
 * payload length; the index and key-info lookups resolve on the fourth byte
 * and take no fifth write. smc_request() sends the length-framed form,
 * smc_request_bare() the four-byte form. A test that always sends the fifth
 * byte passes under either framing and cannot tell them apart.
 */

#include "qemu/osdep.h"
#include "libqtest.h"

#define APPLESMC_BASE           0x300
#define DATA_PORT               (APPLESMC_BASE + 0x00)
#define CMD_PORT                (APPLESMC_BASE + 0x04)
#define ERR_PORT                (APPLESMC_BASE + 0x1e)

#define CMD_READ                0x10
#define CMD_WRITE               0x11
#define CMD_BY_INDEX            0x12
#define CMD_KEY_TYPE            0x13

#define ST_1E_CMD_DONE          0x00
#define ST_1E_CMD_INTRUPTED     0x80
#define ST_1E_STILL_BAD_CMD     0x81
#define ST_1E_BAD_CMD           0x82
#define ST_1E_NOEXIST           0x84
#define ST_1E_BAD_INDEX         0xb8

/* Six-byte key-info layout returned by CMD_KEY_TYPE. */
/* Status-port bit reporting that a payload is waiting to be drained. */
#define ST_DATA_READY           0x01

/* Attribute bits, as published in the key-info block. */
#define ATTR_PRIVATE            0x01
#define ATTR_FUNCTION           0x10
#define ATTR_WRITE              0x40
#define ATTR_READ               0x80

#define INFO_LEN                6
#define INFO_SIZE_OFF           0
#define INFO_TYPE_OFF           1
#define INFO_ATTR_OFF           5

#define MAX_KEYS                64

/* 64 characters, same shape as the fake used by bios-tables-test. */
static const char *fake_osk =
    "any64characterfakeoskisenough"
    "topreventinvalidkeywarningsonstderr";

/* The index argument and the "#KEY" value are both big-endian on the wire. */
static void put_be32(uint8_t out[4], uint32_t v)
{
    out[0] = v >> 24;
    out[1] = v >> 16;
    out[2] = v >> 8;
    out[3] = v;
}

static uint32_t get_be32(const uint8_t in[4])
{
    return ((uint32_t)in[0] << 24) | ((uint32_t)in[1] << 16) |
           ((uint32_t)in[2] << 8) | in[3];
}

static QTestState *applesmc_start(void)
{
    return qtest_initf("-device isa-applesmc,osk=%s", fake_osk);
}

/* Command plus its four argument bytes and the payload-length write. */
static void smc_request(QTestState *qts, uint8_t cmd, const void *arg,
                        uint8_t len)
{
    const uint8_t *bytes = arg;
    int i;

    qtest_outb(qts, CMD_PORT, cmd);
    for (i = 0; i < 4; i++) {
        qtest_outb(qts, DATA_PORT, bytes[i]);
    }
    qtest_outb(qts, DATA_PORT, len);
}

static uint8_t smc_err(QTestState *qts)
{
    return qtest_inb(qts, ERR_PORT);
}

static uint8_t smc_status(QTestState *qts)
{
    return qtest_inb(qts, CMD_PORT);
}

/* Write a command and exactly four argument bytes -- no length write. */
static void smc_request_bare(QTestState *qts, uint8_t cmd, const void *arg)
{
    const uint8_t *bytes = arg;
    int i;

    qtest_outb(qts, CMD_PORT, cmd);
    for (i = 0; i < 4; i++) {
        qtest_outb(qts, DATA_PORT, bytes[i]);
    }
}

static void smc_take(QTestState *qts, uint8_t *buf, uint8_t len)
{
    int i;

    for (i = 0; i < len; i++) {
        buf[i] = qtest_inb(qts, DATA_PORT);
    }
}

static bool smc_read_key(QTestState *qts, const char *key, uint8_t *buf,
                         uint8_t len)
{
    smc_request(qts, CMD_READ, key, len);
    if (smc_err(qts) != ST_1E_CMD_DONE) {
        return false;
    }
    smc_take(qts, buf, len);
    return true;
}

static bool smc_key_by_index(QTestState *qts, uint32_t index, char out[4])
{
    uint8_t be[4];

    put_be32(be, index);
    smc_request(qts, CMD_BY_INDEX, be, 4);
    if (smc_err(qts) != ST_1E_CMD_DONE) {
        return false;
    }
    smc_take(qts, (uint8_t *)out, 4);
    return true;
}

static bool smc_key_info(QTestState *qts, const char *key,
                         uint8_t info[INFO_LEN])
{
    smc_request(qts, CMD_KEY_TYPE, key, INFO_LEN);
    if (smc_err(qts) != ST_1E_CMD_DONE) {
        return false;
    }
    smc_take(qts, info, INFO_LEN);
    return true;
}

static uint32_t smc_key_count(QTestState *qts)
{
    uint8_t buf[4];

    g_assert_true(smc_read_key(qts, "#KEY", buf, 4));
    return get_be32(buf);
}

/*
 * The count is derived from the key list, so assert it against what the sweep
 * actually returns rather than against a literal. A hardcoded expectation
 * would keep passing after a key is added and the count stops matching.
 */
static void test_key_count_matches_enumeration(void)
{
    QTestState *qts = applesmc_start();
    uint32_t count = smc_key_count(qts);
    uint32_t i;
    char name[4];

    g_assert_cmpuint(count, >, 0);
    g_assert_cmpuint(count, <=, MAX_KEYS);

    for (i = 0; i < count; i++) {
        g_assert_true(smc_key_by_index(qts, i, name));
    }

    /* One past the last key ends the sweep. */
    g_assert_false(smc_key_by_index(qts, count, name));

    qtest_quit(qts);
}

/*
 * Linux's applesmc driver binary-searches the key index space with strcmp
 * against a midpoint index, so a single inversion anywhere makes keys
 * unfindable. Endpoints alone would not catch one.
 */
static void test_enumeration_is_sorted(void)
{
    QTestState *qts = applesmc_start();
    uint32_t count = smc_key_count(qts);
    char prev[4], cur[4];
    uint32_t i;

    g_assert_true(smc_key_by_index(qts, 0, prev));
    for (i = 1; i < count; i++) {
        g_assert_true(smc_key_by_index(qts, i, cur));
        g_assert_cmpint(memcmp(prev, cur, 4), <, 0);
        memcpy(prev, cur, 4);
    }

    /* '#' is 0x23, below every other key's first byte. */
    g_assert_true(smc_key_by_index(qts, 0, cur));
    g_assert_cmpint(memcmp(cur, "#KEY", 4), ==, 0);

    qtest_quit(qts);
}

static void test_index_is_stable(void)
{
    QTestState *qts = applesmc_start();
    char first[4], again[4];

    g_assert_true(smc_key_by_index(qts, 0, first));
    g_assert_true(smc_key_by_index(qts, 0, again));
    g_assert_cmpint(memcmp(first, again, 4), ==, 0);

    qtest_quit(qts);
}

static void test_index_out_of_range(void)
{
    QTestState *qts = applesmc_start();
    uint32_t count = smc_key_count(qts);
    uint8_t be[4];
    char name[4];

    put_be32(be, count);
    smc_request(qts, CMD_BY_INDEX, be, 4);
    g_assert_cmpuint(smc_err(qts), ==, ST_1E_BAD_INDEX);

    /* Far past the end behaves the same as one past it. */
    g_assert_false(smc_key_by_index(qts, count + 1000, name));
    g_assert_cmpuint(smc_err(qts), ==, ST_1E_BAD_INDEX);

    qtest_quit(qts);
}

/* Every enumerated name must be readable by name. */
static void test_every_index_resolves(void)
{
    QTestState *qts = applesmc_start();
    uint32_t count = smc_key_count(qts);
    uint8_t info[INFO_LEN];
    char name[4];
    uint32_t i;

    for (i = 0; i < count; i++) {
        g_assert_true(smc_key_by_index(qts, i, name));
        g_assert_true(smc_key_info(qts, name, info));
        g_assert_cmpuint(info[INFO_SIZE_OFF], >, 0);
    }

    qtest_quit(qts);
}

static void assert_key_info(QTestState *qts, const char *key,
                            uint8_t expect_len, const char *expect_type,
                            uint8_t expect_attr)
{
    uint8_t info[INFO_LEN];

    g_assert_true(smc_key_info(qts, key, info));
    g_assert_cmpuint(info[INFO_SIZE_OFF], ==, expect_len);
    g_assert_cmpint(memcmp(&info[INFO_TYPE_OFF], expect_type, 4), ==, 0);
    /*
     * Compare the whole attribute byte. Asserting only the READ bit would
     * let WRITE, PRIVATE or FUNCTION be dropped from a key without any test
     * noticing, and a guest reads all four to decide what it may do.
     */
    g_assert_cmphex(info[INFO_ATTR_OFF], ==, expect_attr);
}

static void test_key_info(void)
{
    QTestState *qts = applesmc_start();
    uint8_t info[INFO_LEN];

    assert_key_info(qts, "#KEY", 4, "ui32", ATTR_READ);
    assert_key_info(qts, "OSK0", 32, "ch8*", ATTR_READ | ATTR_FUNCTION);
    assert_key_info(qts, "OSK1", 32, "ch8*", ATTR_READ | ATTR_FUNCTION);
    assert_key_info(qts, "NATJ", 1, "ui8 ",
                    ATTR_READ | ATTR_WRITE | ATTR_PRIVATE);
    assert_key_info(qts, "MSSP", 1, "ui8 ", ATTR_READ);
    assert_key_info(qts, "MSSD", 1, "si8 ",
                    ATTR_READ | ATTR_WRITE | ATTR_PRIVATE);
    /* REV is the only key whose type is not a plain identifier. */
    assert_key_info(qts, "REV ", 6, "{rev", ATTR_READ);

    g_assert_false(smc_key_info(qts, "ZZZZ", info));
    g_assert_cmpuint(smc_err(qts), ==, ST_1E_NOEXIST);

    qtest_quit(qts);
}

static void test_read_values(void)
{
    QTestState *qts = applesmc_start();
    uint8_t buf[32];

    /* MSSD was 0 before the upstream typo fix. */
    g_assert_true(smc_read_key(qts, "MSSD", buf, 1));
    g_assert_cmpuint(buf[0], ==, 0x03);

    g_assert_true(smc_read_key(qts, "NATJ", buf, 1));
    g_assert_cmpuint(buf[0], ==, 0x00);

    /* OSK0 and OSK1 are what the guest reads to unlock; they must be exact. */
    g_assert_true(smc_read_key(qts, "OSK0", buf, 32));
    g_assert_cmpint(memcmp(buf, fake_osk, 32), ==, 0);
    g_assert_true(smc_read_key(qts, "OSK1", buf, 32));
    g_assert_cmpint(memcmp(buf, fake_osk + 32, 32), ==, 0);

    qtest_quit(qts);
}

/*
 * A read with nothing resolved must not hand back the previous command's
 * last byte, or a failed read is indistinguishable from a successful one.
 */
static void test_no_stale_data(void)
{
    QTestState *qts = applesmc_start();
    uint8_t buf[32];
    uint8_t first, second;

    /* Leave a distinctive non-zero byte behind. */
    g_assert_true(smc_read_key(qts, "MSSD", buf, 1));
    g_assert_cmpuint(buf[0], ==, 0x03);

    /* Now fail a lookup and read anyway. */
    smc_request(qts, CMD_READ, "ZZZZ", 1);
    g_assert_cmpuint(smc_err(qts), ==, ST_1E_NOEXIST);
    first = qtest_inb(qts, DATA_PORT);
    g_assert_cmpuint(first, !=, 0x03);

    /* Two failed reads agree with each other. */
    second = qtest_inb(qts, DATA_PORT);
    g_assert_cmpuint(second, ==, first);

    qtest_quit(qts);
}

/*
 * A command issued while a previous one is still mid-sequence must be refused
 * with CMD_INTRUPTED. Nothing but the status check in applesmc_io_cmd_write()
 * enforces that, and the accepted-command arm now carries three commands.
 */
static void test_command_interrupted(void)
{
    QTestState *qts = applesmc_start();
    uint8_t buf[4];

    /* Start a read, then abandon it part-way and issue another command. */
    qtest_outb(qts, CMD_PORT, CMD_READ);
    qtest_outb(qts, DATA_PORT, '#');
    qtest_outb(qts, DATA_PORT, 'K');
    qtest_outb(qts, CMD_PORT, CMD_BY_INDEX);
    g_assert_cmpuint(smc_err(qts), ==, ST_1E_CMD_INTRUPTED);

    /* Same for the key-info command. */
    qtest_outb(qts, CMD_PORT, CMD_READ);
    qtest_outb(qts, DATA_PORT, '#');
    qtest_outb(qts, CMD_PORT, CMD_KEY_TYPE);
    g_assert_cmpuint(smc_err(qts), ==, ST_1E_CMD_INTRUPTED);

    /* The device recovers on the command after the refused one. */
    g_assert_true(smc_read_key(qts, "#KEY", buf, 4));

    qtest_quit(qts);
}

/*
 * Regression: WRITE_CMD is still unimplemented. Once the accepted-command
 * arm carries three commands, `default:` is no longer the only other arm and
 * this behaviour can vanish silently.
 */
static void test_write_command_still_rejected(void)
{
    QTestState *qts = applesmc_start();

    qtest_outb(qts, CMD_PORT, CMD_WRITE);
    g_assert_cmpuint(smc_err(qts), ==, ST_1E_BAD_CMD);

    qtest_outb(qts, CMD_PORT, 0x7f);
    g_assert_cmpuint(smc_err(qts), ==, ST_1E_BAD_CMD);

    qtest_quit(qts);
}

/* Short and over-long argument writes must leave the device usable. */
static void test_malformed_input_phase(void)
{
    QTestState *qts = applesmc_start();
    uint8_t be[4], buf[4];
    char name[4];

    /* Fewer than four argument bytes, then abandon. */
    qtest_outb(qts, CMD_PORT, CMD_BY_INDEX);
    qtest_outb(qts, DATA_PORT, 0x00);
    qtest_outb(qts, DATA_PORT, 0x00);
    qtest_outb(qts, CMD_PORT, CMD_READ);
    g_assert_cmpuint(smc_err(qts), ==, ST_1E_CMD_INTRUPTED);
    g_assert_true(smc_read_key(qts, "#KEY", buf, 4));

    /* More writes than the payload needs, after resolution. */
    put_be32(be, 0);
    smc_request(qts, CMD_BY_INDEX, be, 4);
    qtest_outb(qts, DATA_PORT, 0xff);
    qtest_outb(qts, DATA_PORT, 0xff);
    g_assert_cmpuint(smc_err(qts), ==, ST_1E_CMD_DONE);
    smc_take(qts, (uint8_t *)name, 4);
    g_assert_cmpint(memcmp(name, "#KEY", 4), ==, 0);

    qtest_quit(qts);
}

/*
 * The error port latches and reading it does not clear it, so a successful
 * command has to, or a resolved failure keeps being reported.
 */
static void test_error_clears_on_success(void)
{
    QTestState *qts = applesmc_start();
    uint32_t count = smc_key_count(qts);
    uint8_t be[4], buf[4];

    put_be32(be, count);
    smc_request(qts, CMD_BY_INDEX, be, 4);
    g_assert_cmpuint(smc_err(qts), ==, ST_1E_BAD_INDEX);
    /* Still latched on a second look. */
    g_assert_cmpuint(smc_err(qts), ==, ST_1E_BAD_INDEX);

    g_assert_true(smc_read_key(qts, "#KEY", buf, 4));
    g_assert_cmpuint(smc_err(qts), ==, ST_1E_CMD_DONE);

    qtest_quit(qts);
}

/*
 * Framing differs per command, and getting it wrong deadlocks a real guest.
 * macOS writes four argument bytes for the index and key-info lookups and
 * then polls the status port; it sends no fifth length write for them. It
 * does send one for READ_CMD. A test that always writes the fifth byte
 * passes under either framing and cannot tell them apart, so assert the
 * bare four-byte form here and pin READ_CMD's asymmetry alongside it.
 */
static void test_framing_per_command(void)
{
    QTestState *qts = applesmc_start();
    uint8_t info[INFO_LEN];
    uint8_t be[4];
    char name[4];

    /* GET_KEY_BY_INDEX resolves on the fourth byte. */
    put_be32(be, 0);
    smc_request_bare(qts, CMD_BY_INDEX, be);
    g_assert_cmpuint(smc_status(qts) & 0x01, ==, 0x01);
    g_assert_cmpuint(smc_err(qts), ==, ST_1E_CMD_DONE);
    smc_take(qts, (uint8_t *)name, 4);
    g_assert_cmpint(memcmp(name, "#KEY", 4), ==, 0);

    /* GET_KEY_TYPE resolves on the fourth byte too. */
    smc_request_bare(qts, CMD_KEY_TYPE, "OSK0");
    g_assert_cmpuint(smc_status(qts) & 0x01, ==, 0x01);
    smc_take(qts, info, INFO_LEN);
    g_assert_cmpuint(info[INFO_SIZE_OFF], ==, 32);

    /* READ_CMD does not: four bytes leave it without data. */
    smc_request_bare(qts, CMD_READ, "MSSD");
    g_assert_cmpuint(smc_status(qts) & 0x01, ==, 0x00);
    /* The fifth write carries the payload length and resolves it. */
    qtest_outb(qts, DATA_PORT, 1);
    g_assert_cmpuint(smc_status(qts) & 0x01, ==, 0x01);
    smc_take(qts, info, 1);
    g_assert_cmpuint(info[0], ==, 0x03);

    qtest_quit(qts);
}

/*
 * A refused command must not stay armed. Refusal latches an error and re-arms
 * the argument phase, so if the command is left in place the bytes that follow
 * resolve the *previous* command and clear the latch along with it -- handing
 * the guest a payload it never asked for and an error port reading success.
 */
static void test_refused_command_does_not_resolve(void)
{
    QTestState *qts = applesmc_start();
    uint8_t buf[4];
    int i;

    /* Complete a command first, so there is something stale to resolve. */
    g_assert_true(smc_read_key(qts, "#KEY", buf, 4));

    /* An unimplemented opcode, then a full argument phase behind it. */
    qtest_outb(qts, CMD_PORT, CMD_WRITE);
    g_assert_cmpuint(smc_err(qts), ==, ST_1E_BAD_CMD);
    for (i = 0; i < 4; i++) {
        qtest_outb(qts, DATA_PORT, "MSSD"[i]);
    }
    qtest_outb(qts, DATA_PORT, 1);
    g_assert_cmphex(smc_status(qts) & ST_DATA_READY, ==, 0x00);
    g_assert_cmpuint(smc_err(qts), ==, ST_1E_STILL_BAD_CMD);

    /* Same for a command refused because another was mid-sequence. */
    qtest_outb(qts, CMD_PORT, CMD_READ);
    qtest_outb(qts, DATA_PORT, '#');
    qtest_outb(qts, CMD_PORT, CMD_BY_INDEX);
    g_assert_cmpuint(smc_err(qts), ==, ST_1E_CMD_INTRUPTED);
    for (i = 0; i < 4; i++) {
        qtest_outb(qts, DATA_PORT, 0x00);
    }
    g_assert_cmphex(smc_status(qts) & ST_DATA_READY, ==, 0x00);
    g_assert_cmpuint(smc_err(qts), ==, ST_1E_STILL_BAD_CMD);

    /* And the device is still usable afterwards. */
    g_assert_true(smc_read_key(qts, "#KEY", buf, 4));

    qtest_quit(qts);
}

/*
 * The payload length a client writes to close a READ_CMD request is discarded.
 * The device always stages the key's own length, which is what upstream did
 * before this series and what every known client relies on -- Linux's applesmc
 * driver and macOS both ask for exactly the length the key reports. Asking for
 * less does not produce a short payload; it produces the whole one, and the
 * undrained remainder blocks the next command until it is read or discarded.
 *
 * Nothing here argues that is the right contract. It is pinned so that a later
 * change to honour the requested length has to be a deliberate one, made with
 * evidence about what real firmware does, rather than an accident.
 */
static void test_requested_length_is_ignored(void)
{
    QTestState *qts = applesmc_start();
    uint8_t buf[32];

    /* Ask for one byte of a 32-byte key; the whole key is staged anyway. */
    smc_request(qts, CMD_READ, "OSK0", 1);
    g_assert_cmpuint(smc_err(qts), ==, ST_1E_CMD_DONE);
    smc_take(qts, buf, 32);
    g_assert_cmpint(memcmp(buf, fake_osk, 32), ==, 0);
    g_assert_cmphex(smc_status(qts) & ST_DATA_READY, ==, 0x00);

    /* Same request, but stop after one byte: the payload is still pending. */
    smc_request(qts, CMD_READ, "OSK0", 1);
    g_assert_cmpuint(smc_err(qts), ==, ST_1E_CMD_DONE);
    buf[0] = qtest_inb(qts, DATA_PORT);
    g_assert_cmphex(smc_status(qts) & ST_DATA_READY, ==, ST_DATA_READY);

    /* So the next command is refused rather than overwriting it silently. */
    qtest_outb(qts, CMD_PORT, CMD_READ);
    g_assert_cmpuint(smc_err(qts), ==, ST_1E_CMD_INTRUPTED);

    /* Refusal drops the remainder, and the device recovers on its own. */
    g_assert_cmphex(smc_status(qts) & ST_DATA_READY, ==, 0x00);
    g_assert_true(smc_read_key(qts, "MSSP", buf, 1));

    qtest_quit(qts);
}

int main(int argc, char **argv)
{
    g_test_init(&argc, &argv, NULL);

    qtest_add_func("/applesmc/key-count-matches-enumeration",
                   test_key_count_matches_enumeration);
    qtest_add_func("/applesmc/enumeration-is-sorted",
                   test_enumeration_is_sorted);
    qtest_add_func("/applesmc/index-is-stable", test_index_is_stable);
    qtest_add_func("/applesmc/index-out-of-range", test_index_out_of_range);
    qtest_add_func("/applesmc/every-index-resolves", test_every_index_resolves);
    qtest_add_func("/applesmc/key-info", test_key_info);
    qtest_add_func("/applesmc/read-values", test_read_values);
    qtest_add_func("/applesmc/no-stale-data", test_no_stale_data);
    qtest_add_func("/applesmc/command-interrupted", test_command_interrupted);
    qtest_add_func("/applesmc/write-command-still-rejected",
                   test_write_command_still_rejected);
    qtest_add_func("/applesmc/malformed-input-phase",
                   test_malformed_input_phase);
    qtest_add_func("/applesmc/error-clears-on-success",
                   test_error_clears_on_success);
    qtest_add_func("/applesmc/refused-command-does-not-resolve",
                   test_refused_command_does_not_resolve);
    qtest_add_func("/applesmc/framing-per-command", test_framing_per_command);
    qtest_add_func("/applesmc/requested-length-is-ignored",
                   test_requested_length_is_ignored);

    return g_test_run();
}
