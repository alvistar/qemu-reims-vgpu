/*
 *  Apple SMC controller
 *
 *  Copyright (c) 2007 Alexander Graf
 *
 *  Authors: Alexander Graf <agraf@suse.de>
 *           Susanne Graf <suse@csgraf.de>
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, see <http://www.gnu.org/licenses/>.
 *
 * *****************************************************************
 *
 * In all Intel-based Apple hardware there is an SMC chip to control the
 * backlight, fans and several other generic device parameters. It also
 * contains the magic keys used to dongle Mac OS X to the device.
 *
 * This driver was mostly created by looking at the Linux AppleSMC driver
 * implementation and does not support IRQ.
 *
 */

#include "qemu/osdep.h"
#include "hw/isa/isa.h"
#include "hw/core/qdev-properties.h"
#include "ui/console.h"
#include "qemu/error-report.h"
#include "qemu/module.h"
#include "qemu/timer.h"
#include "qom/object.h"
#include "hw/acpi/acpi_aml_interface.h"

/* #define DEBUG_SMC */

#define APPLESMC_DEFAULT_IOBASE        0x300
#define TYPE_APPLE_SMC "isa-applesmc"
#define APPLESMC_MAX_DATA_LENGTH       32
#define APPLESMC_PROP_IO_BASE "iobase"

enum {
    APPLESMC_DATA_PORT               = 0x00,
    APPLESMC_CMD_PORT                = 0x04,
    APPLESMC_ERR_PORT                = 0x1e,
    APPLESMC_NUM_PORTS               = 0x20,
};

enum {
    /* No command in flight. Not a value the guest can write as a command. */
    APPLESMC_NO_CMD                  = 0x00,
    APPLESMC_READ_CMD                = 0x10,
    APPLESMC_WRITE_CMD               = 0x11,
    APPLESMC_GET_KEY_BY_INDEX_CMD    = 0x12,
    APPLESMC_GET_KEY_TYPE_CMD        = 0x13,
};

enum {
    APPLESMC_ST_CMD_DONE             = 0x00,
    APPLESMC_ST_DATA_READY           = 0x01,
    APPLESMC_ST_BUSY                 = 0x02,
    APPLESMC_ST_ACK                  = 0x04,
    APPLESMC_ST_NEW_CMD              = 0x08,
};

/*
 * Key attribute bits. A real SMC reports these alongside the value size and
 * type code in its key-info structure. Values follow VirtualBox's DevSmc.cpp
 * key table, which macOS accepts; only the bits this device uses are defined.
 */
enum {
    APPLESMC_ATTR_PRIVATE            = 0x01,
    APPLESMC_ATTR_FUNCTION           = 0x10,
    APPLESMC_ATTR_WRITE              = 0x40,
    APPLESMC_ATTR_READ               = 0x80,
};

enum {
    APPLESMC_ST_1E_CMD_INTRUPTED     = 0x80,
    APPLESMC_ST_1E_STILL_BAD_CMD     = 0x81,
    APPLESMC_ST_1E_BAD_CMD           = 0x82,
    APPLESMC_ST_1E_NOEXIST           = 0x84,
    APPLESMC_ST_1E_WRITEONLY         = 0x85,
    APPLESMC_ST_1E_READONLY          = 0x86,
    APPLESMC_ST_1E_BAD_INDEX         = 0xb8,
};

#ifdef DEBUG_SMC
#define smc_debug(...) fprintf(stderr, "AppleSMC: " __VA_ARGS__)
#else
#define smc_debug(...) do { } while (0)
#endif

static char default_osk[64] = "This is a dummy key. Enter the real key "
                              "using the -osk parameter";

struct AppleSMCData {
    uint8_t len;
    const char *key;
    const char *type;
    uint8_t attr;
    const char *data;
    QLIST_ENTRY(AppleSMCData) node;
};

OBJECT_DECLARE_SIMPLE_TYPE(AppleSMCState, APPLE_SMC)

struct AppleSMCState {
    ISADevice parent_obj;

    MemoryRegion io_data;
    MemoryRegion io_cmd;
    MemoryRegion io_err;
    uint32_t iobase;
    uint8_t cmd;
    uint8_t status;
    uint8_t status_1e;
    uint8_t last_ret;
    char key[4];
    uint8_t read_pos;
    uint8_t data_len;
    uint8_t data_pos;
    uint8_t data[255];
    char *osk;
    /*
     * Value backing the "#KEY" entry. applesmc_add_key() stores a pointer
     * rather than copying, so a count derived from the list needs storage
     * that lives as long as the device, the way osk does. Filled once at
     * realize, after every key is registered.
     */
    uint8_t key_count[4];
    QLIST_HEAD(, AppleSMCData) data_def;
};

/*
 * Command sequence. All three commands accumulate four argument bytes into
 * s->key, but they do NOT share a resolution point:
 *
 *   cmd port (base + 0x04)     data port (base + 0x00)
 *   ----------------------     -------------------------------------------
 *   0x10 READ              ->  4 key bytes, then a 5th write carrying the
 *                              payload length. The 5th write resolves; its
 *                              value is ignored and d->len bytes are served
 *                                                  -> read d->len value bytes
 *   0x12 GET_KEY_BY_INDEX  ->  4 index bytes big-endian. The 4th write
 *                              resolves            -> read 4 key-name bytes
 *   0x13 GET_KEY_TYPE      ->  4 key bytes. The 4th write resolves
 *                                                  -> read 6 info bytes:
 *                                                     [len | type[4] | attr]
 *   anything else          ->  err port (base + 0x1e) reads BAD_CMD
 *
 * The asymmetry is not a simplification opportunity: macOS sends no fifth
 * write for 0x12 and 0x13, so waiting for one leaves the device parked while
 * the guest polls the status port forever. applesmc_io_data_write() encodes
 * it as resolve_pos.
 *
 * A command issued while a previous one is still mid-sequence is refused with
 * CMD_INTRUPTED. The error port latches until a command succeeds -- reading it
 * does not clear it. A partially drained payload leaves DATA_READY set, so the
 * next command is refused until the client finishes reading.
 */
static void applesmc_io_cmd_write(void *opaque, hwaddr addr, uint64_t val,
                                  unsigned size)
{
    AppleSMCState *s = opaque;
    uint8_t status = s->status & 0x0f;

    smc_debug("CMD received: 0x%02x\n", (uint8_t)val);
    switch (val) {
    case APPLESMC_READ_CMD:
    case APPLESMC_GET_KEY_BY_INDEX_CMD:
    case APPLESMC_GET_KEY_TYPE_CMD:
        /* did last command run through OK? */
        if (status == APPLESMC_ST_CMD_DONE || status == APPLESMC_ST_NEW_CMD) {
            s->cmd = val;
            s->status = APPLESMC_ST_NEW_CMD | APPLESMC_ST_ACK;
        } else {
            smc_debug("ERROR: previous command interrupted!\n");
            s->cmd = APPLESMC_NO_CMD;
            s->status = APPLESMC_ST_NEW_CMD;
            s->status_1e = APPLESMC_ST_1E_CMD_INTRUPTED;
        }
        break;
    default:
        smc_debug("UNEXPECTED CMD 0x%02x\n", (uint8_t)val);
        s->cmd = APPLESMC_NO_CMD;
        s->status = APPLESMC_ST_NEW_CMD;
        s->status_1e = APPLESMC_ST_1E_BAD_CMD;
    }
    s->read_pos = 0;
    s->data_pos = 0;
}

static const struct AppleSMCData *applesmc_find_key(AppleSMCState *s)
{
    struct AppleSMCData *d;

    QLIST_FOREACH(d, &s->data_def, node) {
        if (!memcmp(d->key, s->key, 4)) {
            return d;
        }
    }
    return NULL;
}

static const struct AppleSMCData *applesmc_key_by_index(AppleSMCState *s,
                                                        uint32_t index)
{
    struct AppleSMCData *d;
    uint32_t i = 0;

    QLIST_FOREACH(d, &s->data_def, node) {
        if (i++ == index) {
            return d;
        }
    }
    return NULL;
}

/* Publish a resolved payload and clear the latched error. */
static void applesmc_take_payload(AppleSMCState *s, const void *data,
                                  uint8_t len)
{
    memcpy(s->data, data, len);
    s->data_len = len;
    s->data_pos = 0;
    s->status = APPLESMC_ST_ACK | APPLESMC_ST_DATA_READY;
    s->status_1e = APPLESMC_ST_CMD_DONE;
}

static void applesmc_fail(AppleSMCState *s, uint8_t err)
{
    s->status = APPLESMC_ST_CMD_DONE;
    s->status_1e = err;
}

/*
 * Runs on the resolving argument write, once s->key holds four accumulated
 * bytes: the fifth data write for READ_CMD, the fourth for the index and
 * key-info lookups.
 */
static void applesmc_resolve(AppleSMCState *s)
{
    const struct AppleSMCData *d;
    uint8_t info[6];
    uint32_t index;

    switch (s->cmd) {
    case APPLESMC_READ_CMD:
        d = applesmc_find_key(s);
        if (d == NULL) {
            smc_debug("READ_CMD: key '%c%c%c%c' not found!\n",
                      s->key[0], s->key[1], s->key[2], s->key[3]);
            applesmc_fail(s, APPLESMC_ST_1E_NOEXIST);
            return;
        }
        applesmc_take_payload(s, d->data, d->len);
        break;
    case APPLESMC_GET_KEY_BY_INDEX_CMD:
        index = ldl_be_p(s->key);
        d = applesmc_key_by_index(s, index);
        if (d == NULL) {
            smc_debug("GET_KEY_BY_INDEX: index %u past end of key list\n",
                      index);
            applesmc_fail(s, APPLESMC_ST_1E_BAD_INDEX);
            return;
        }
        applesmc_take_payload(s, d->key, 4);
        break;
    case APPLESMC_GET_KEY_TYPE_CMD:
        d = applesmc_find_key(s);
        if (d == NULL) {
            smc_debug("GET_KEY_TYPE: key '%c%c%c%c' not found!\n",
                      s->key[0], s->key[1], s->key[2], s->key[3]);
            applesmc_fail(s, APPLESMC_ST_1E_NOEXIST);
            return;
        }
        info[0] = d->len;
        memcpy(&info[1], d->type, 4);
        info[5] = d->attr;
        applesmc_take_payload(s, info, sizeof(info));
        break;
    }
}

static void applesmc_io_data_write(void *opaque, hwaddr addr, uint64_t val,
                                   unsigned size)
{
    AppleSMCState *s = opaque;
    /*
     * Which argument write makes the payload available. READ_CMD takes four
     * key bytes and then a fifth write carrying the payload length, which is
     * what resolves it. The index and key-info lookups resolve on the fourth
     * byte and the client polls the status port from there; macOS sends no
     * fifth write for them, so waiting for one deadlocks the guest.
     */
    uint8_t resolve_pos = (s->cmd == APPLESMC_READ_CMD) ? 4 : 3;

    smc_debug("DATA received: 0x%02x\n", (uint8_t)val);
    switch (s->cmd) {
    case APPLESMC_READ_CMD:
    case APPLESMC_GET_KEY_BY_INDEX_CMD:
    case APPLESMC_GET_KEY_TYPE_CMD:
        if ((s->status & 0x0f) == APPLESMC_ST_CMD_DONE) {
            break;
        }
        if (s->read_pos < 4) {
            s->key[s->read_pos] = val;
            s->status = APPLESMC_ST_ACK;
        }
        if (s->read_pos == resolve_pos) {
            applesmc_resolve(s);
        }
        s->read_pos++;
        break;
    default:
        s->status = APPLESMC_ST_CMD_DONE;
        s->status_1e = APPLESMC_ST_1E_STILL_BAD_CMD;
    }
}

static void applesmc_io_err_write(void *opaque, hwaddr addr, uint64_t val,
                                  unsigned size)
{
    smc_debug("ERR_CODE received: 0x%02x, ignoring!\n", (uint8_t)val);
    /* NOTE: writing to the error port not supported! */
}

static uint64_t applesmc_io_data_read(void *opaque, hwaddr addr, unsigned size)
{
    AppleSMCState *s = opaque;

    switch (s->cmd) {
    case APPLESMC_READ_CMD:
    case APPLESMC_GET_KEY_BY_INDEX_CMD:
    case APPLESMC_GET_KEY_TYPE_CMD:
        if (!(s->status & APPLESMC_ST_DATA_READY)) {
            /*
             * Nothing resolved for this command, so there is no payload to
             * serve. Return a defined value instead of whatever the previous
             * command left behind: a stale byte is indistinguishable from a
             * real one, and a failed "#KEY" read handing back a leftover byte
             * is how a client ends up acting on a key count that was never
             * reported.
             */
            s->last_ret = 0x00;
            break;
        }
        if (s->data_pos < s->data_len) {
            s->last_ret = s->data[s->data_pos];
            smc_debug("READ '%c%c%c%c'[%d] = %02x\n",
                      s->key[0], s->key[1], s->key[2], s->key[3],
                      s->data_pos, s->last_ret);
            s->data_pos++;
            if (s->data_pos == s->data_len) {
                s->status = APPLESMC_ST_CMD_DONE;
                smc_debug("READ '%c%c%c%c' Len=%d complete!\n",
                          s->key[0], s->key[1], s->key[2], s->key[3],
                          s->data_len);
            } else {
                s->status = APPLESMC_ST_ACK | APPLESMC_ST_DATA_READY;
            }
        }
        break;
    default:
        s->last_ret = 0x00;
        s->status = APPLESMC_ST_CMD_DONE;
        s->status_1e = APPLESMC_ST_1E_STILL_BAD_CMD;
    }
    smc_debug("DATA sent: 0x%02x\n", s->last_ret);

    return s->last_ret;
}

static uint64_t applesmc_io_cmd_read(void *opaque, hwaddr addr, unsigned size)
{
    AppleSMCState *s = opaque;

    smc_debug("CMD sent: 0x%02x\n", s->status);
    return s->status;
}

static uint64_t applesmc_io_err_read(void *opaque, hwaddr addr, unsigned size)
{
    AppleSMCState *s = opaque;

    /* NOTE: read does not clear the 1e status */
    smc_debug("ERR_CODE sent: 0x%02x\n", s->status_1e);
    return s->status_1e;
}

static void applesmc_add_key(AppleSMCState *s, const char *key,
                             const char *type, int len, uint8_t attr,
                             const char *data)
{
    struct AppleSMCData *def;

    def = g_new0(struct AppleSMCData, 1);
    def->key = key;
    def->type = type;
    def->len = len;
    def->attr = attr;
    def->data = data;

    QLIST_INSERT_HEAD(&s->data_def, def, node);
}

static void qdev_applesmc_isa_reset(DeviceState *dev)
{
    AppleSMCState *s = APPLE_SMC(dev);

    s->status = 0x00;
    s->status_1e = 0x00;
    s->last_ret = 0x00;
}

static const MemoryRegionOps applesmc_data_io_ops = {
    .write = applesmc_io_data_write,
    .read = applesmc_io_data_read,
    .endianness = DEVICE_NATIVE_ENDIAN,
    .impl = {
        .min_access_size = 1,
        .max_access_size = 1,
    },
};

static const MemoryRegionOps applesmc_cmd_io_ops = {
    .write = applesmc_io_cmd_write,
    .read = applesmc_io_cmd_read,
    .endianness = DEVICE_NATIVE_ENDIAN,
    .impl = {
        .min_access_size = 1,
        .max_access_size = 1,
    },
};

static const MemoryRegionOps applesmc_err_io_ops = {
    .write = applesmc_io_err_write,
    .read = applesmc_io_err_read,
    .endianness = DEVICE_NATIVE_ENDIAN,
    .impl = {
        .min_access_size = 1,
        .max_access_size = 1,
    },
};

static void applesmc_isa_realize(DeviceState *dev, Error **errp)
{
    AppleSMCState *s = APPLE_SMC(dev);
    struct AppleSMCData *d;
    uint32_t key_count = 0;

    memory_region_init_io(&s->io_data, OBJECT(s), &applesmc_data_io_ops, s,
                          "applesmc-data", 1);
    isa_register_ioport(&s->parent_obj, &s->io_data,
                        s->iobase + APPLESMC_DATA_PORT);

    memory_region_init_io(&s->io_cmd, OBJECT(s), &applesmc_cmd_io_ops, s,
                          "applesmc-cmd", 1);
    isa_register_ioport(&s->parent_obj, &s->io_cmd,
                        s->iobase + APPLESMC_CMD_PORT);

    memory_region_init_io(&s->io_err, OBJECT(s), &applesmc_err_io_ops, s,
                          "applesmc-err", 1);
    isa_register_ioport(&s->parent_obj, &s->io_err,
                        s->iobase + APPLESMC_ERR_PORT);

    if (!s->osk || (strlen(s->osk) != 64)) {
        warn_report("Using AppleSMC with invalid key");
        s->osk = default_osk;
    }

    /*
     * Type codes and attributes follow VirtualBox's DevSmc.cpp key table,
     * which macOS accepts. MSSP is the one key that table does not carry;
     * its entry mirrors NATJ without the write and private bits.
     */
    QLIST_INIT(&s->data_def);
    applesmc_add_key(s, "REV ", "{rev", 6, APPLESMC_ATTR_READ,
                     "\x01\x13\x0f\x00\x00\x03");
    applesmc_add_key(s, "OSK1", "ch8*", 32,
                     APPLESMC_ATTR_READ | APPLESMC_ATTR_FUNCTION, s->osk + 32);
    applesmc_add_key(s, "OSK0", "ch8*", 32,
                     APPLESMC_ATTR_READ | APPLESMC_ATTR_FUNCTION, s->osk);
    applesmc_add_key(s, "NATJ", "ui8 ", 1,
                     APPLESMC_ATTR_READ | APPLESMC_ATTR_WRITE |
                     APPLESMC_ATTR_PRIVATE, "\x00");
    applesmc_add_key(s, "MSSP", "ui8 ", 1, APPLESMC_ATTR_READ, "\x00");
    applesmc_add_key(s, "MSSD", "si8 ", 1,
                     APPLESMC_ATTR_READ | APPLESMC_ATTR_WRITE |
                     APPLESMC_ATTR_PRIVATE, "\x03");
    /*
     * "#KEY" is registered last so head-insertion places it at index 0, where
     * a real SMC keeps it: '#' is 0x23, below the first byte of every other
     * key. Its value is the number of keys the sweep returns, itself
     * included, counted from the list so it cannot drift when a key is added.
     */
    applesmc_add_key(s, "#KEY", "ui32", 4, APPLESMC_ATTR_READ,
                     (const char *)s->key_count);
    QLIST_FOREACH(d, &s->data_def, node) {
        key_count++;
    }
    stl_be_p(s->key_count, key_count);
}

static void applesmc_unrealize(DeviceState *dev)
{
    AppleSMCState *s = APPLE_SMC(dev);
    struct AppleSMCData *d, *next;

    /* Remove existing entries */
    QLIST_FOREACH_SAFE(d, &s->data_def, node, next) {
        QLIST_REMOVE(d, node);
        g_free(d);
    }
}

static const Property applesmc_isa_properties[] = {
    DEFINE_PROP_UINT32(APPLESMC_PROP_IO_BASE, AppleSMCState, iobase,
                       APPLESMC_DEFAULT_IOBASE),
    DEFINE_PROP_STRING("osk", AppleSMCState, osk),
};

static void build_applesmc_aml(AcpiDevAmlIf *adev, Aml *scope)
{
    Aml *crs;
    AppleSMCState *s = APPLE_SMC(adev);
    uint32_t iobase = s->iobase;
    Aml *dev = aml_device("SMC");

    aml_append(dev, aml_name_decl("_HID", aml_eisaid("APP0001")));
    /* device present, functioning, decoding, not shown in UI */
    aml_append(dev, aml_name_decl("_STA", aml_int(0xB)));
    crs = aml_resource_template();
    aml_append(crs,
        aml_io(AML_DECODE16, iobase, iobase, 0x01, APPLESMC_MAX_DATA_LENGTH)
    );
    aml_append(crs, aml_irq_no_flags(6));
    aml_append(dev, aml_name_decl("_CRS", crs));
    aml_append(scope, dev);
}

static void qdev_applesmc_class_init(ObjectClass *klass, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);
    AcpiDevAmlIfClass *adevc = ACPI_DEV_AML_IF_CLASS(klass);

    dc->realize = applesmc_isa_realize;
    dc->unrealize = applesmc_unrealize;
    device_class_set_legacy_reset(dc, qdev_applesmc_isa_reset);
    device_class_set_props(dc, applesmc_isa_properties);
    set_bit(DEVICE_CATEGORY_MISC, dc->categories);
    adevc->build_dev_aml = build_applesmc_aml;
}

static const TypeInfo applesmc_isa_info = {
    .name          = TYPE_APPLE_SMC,
    .parent        = TYPE_ISA_DEVICE,
    .instance_size = sizeof(AppleSMCState),
    .class_init    = qdev_applesmc_class_init,
    .interfaces = (const InterfaceInfo[]) {
        { TYPE_ACPI_DEV_AML_IF },
        { },
    },
};

static void applesmc_register_types(void)
{
    type_register_static(&applesmc_isa_info);
}

type_init(applesmc_register_types)
