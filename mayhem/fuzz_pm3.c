// libFuzzer harness for the proxmark3 host client, through its public library API
// (client/include/pm3.h): pm3_open(NULL) gives an offline session (no device), and
// pm3_console() runs one client command line, exactly as typed at the `pm3 -->` prompt.
//
// One source, several targets: build.sh compiles it once per target with
// -DPM3_TARGET="<name>", which selects a row of the table below. A row lists the command
// templates and how the input reaches them:
//   FILE mode: the input is written to a scratch file "<dir>/in<ext>" and %s is its path
//              (the dump loaders pick the format by file extension).
//   HEX mode:  the input is hex-encoded and %s is that hex string (commands taking -d <hex>).
//   LINE mode: the input is one command line itself (only commands on an allow-list).
//   DIR mode:  the input is a list of records [file index:1][length:2, big endian][bytes]; each
//              record becomes "<dir>/d/<exts[index]>" (an eMRTD dump directory) and %s is the
//              directory. Files from the previous input are removed first.
// When a row has more than one command or extension, the first input byte picks them.
//
// State kept across inputs, on purpose: the offline session itself (preferences, command
// tables). The buffers these commands fill are reset for every input: `trace list` rows start
// with `trace clear` (a failed `trace load`, e.g. of an empty file, keeps the old trace), and
// `data load` empties the graph buffer before reading. The scratch file is rewritten every time.
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "pm3.h"
#include "proxmark3.h"
#include "comms.h"
#include "ui.h"

#ifndef PM3_TARGET
#error "define PM3_TARGET"
#endif

enum mode { M_FILE, M_HEX, M_LINE, M_DIR };

struct target {
    const char *name;
    enum mode mode;
    const char *exts[8];
    const char *cmds[24];
    size_t max_len;  // HEX/LINE: longest input passed on (the client's command line buffer)
};

static const struct target targets[] = {
    // MIFARE Classic dump loaders (fileutils.c pm3_load_dump / loadFileJSONex / EML / MCT)
    {"hf_mf_view", M_FILE, {".json", ".bin", ".eml", ".mct"}, {"hf mf view -v -f %s"}, 0},
    // trace file loader + protocol annotators (cmdtrace.c, cmdhflist.c, crypto1 decryption)
    {
        "trace_list", M_FILE, {".trace"}, {
            "trace clear; trace load -f %s; trace list -1 -c -t 14a", "trace clear; trace load -f %s; trace list -1 -c -t 14b",
            "trace clear; trace load -f %s; trace list -1 -c -t 15", "trace clear; trace load -f %s; trace list -1 -c -t 7816",
            "trace clear; trace load -f %s; trace list -1 -c -t calypso", "trace clear; trace load -f %s; trace list -1 -c -t cryptorf",
            "trace clear; trace load -f %s; trace list -1 -c -t des", "trace clear; trace load -f %s; trace list -1 -c -t felica",
            "trace clear; trace load -f %s; trace list -1 -c -t ht1", "trace clear; trace load -f %s; trace list -1 -c -t ht2",
            "trace clear; trace load -f %s; trace list -1 -c -t hts", "trace clear; trace load -f %s; trace list -1 -c -t htu",
            "trace clear; trace load -f %s; trace list -1 -c -t iclass", "trace clear; trace load -f %s; trace list -1 -c -t legic",
            "trace clear; trace load -f %s; trace list -1 -c -t lto", "trace clear; trace load -f %s; trace list -1 -c -t mf",
            "trace clear; trace load -f %s; trace list -1 -c -t seos", "trace clear; trace load -f %s; trace list -1 -c -t thinfilm",
            "trace clear; trace load -f %s; trace list -1 -c -t topaz", "trace clear; trace load -f %s; trace list -1 -c -t raw",
            "trace clear; trace load -f %s; trace list -1 -c -t mfp", "trace clear; trace load -f %s; trace list -1 -c -t fmcos",
        }, 0
    },
    // NDEF decoder (nfc/ndef.c); -d, as `-f` dies on any short file before NDEF parsing
    // (detect_mfu_dump_format reads past a dump shorter than its header)
    {"nfc_decode", M_HEX, {""}, {"nfc decode -v -d %s"}, 2048},
    // ASN.1 / TLV dumper (crypto/asn1dump.c, asn1utils.c, emv/tlv.c)
    {"data_asn1", M_HEX, {""}, {"data asn1 -d %s"}, 2048},
    // LF signal loader + every LF demodulator (cmddata.c, lfdemod.c, cmdlf*.c)
    {"lf_search", M_FILE, {".pm3"}, {"data load -f %s; lf search -1 -c -u"}, 0},
    // iCLASS dump view (cmdhficlass.c, SIO/ASN.1, wiegand unpack)
    {"hf_iclass_view", M_FILE, {".bin", ".json"}, {"hf iclass view -v -f %s"}, 0},
    // Ultralight/NTAG dump view (cmdhfmfu.c, NDEF of the user memory). The first byte picks
    // .json 3 times in 4: any .bin shorter than the MFU dump header dies in the upstream
    // detect_mfu_dump_format (fileutils.c:4365) before the view runs, while the JSON loader
    // fills a full-size buffer, so it lets most inputs reach printMFUdumpEx and the NDEF parser.
    {"hf_mfu_view", M_FILE, {".bin", ".json", ".json", ".json"}, {"hf mfu view -f %s"}, 0},
    // DESFire dump view (cmdhfmfdes.c, transit parsers)
    {"hf_mfdes_view", M_FILE, {".json", ".bin"}, {"hf mfdes view -v -f %s"}, 0},
    // other HF dump decoders
    {
        "hf_view", M_FILE, {".bin", ".json", ".eml"}, {
            "hf 15 view -f %s", "hf 14b view -v -f %s", "hf topaz view -f %s", "hf legic view -v -f %s",
            "hf xerox view -v -f %s", "hf fudan view -f %s", "hf ntag424 view -v -f %s",
        }, 0
    },
    // LF dump decoders
    {
        "lf_view", M_FILE, {".bin", ".json", ".eml"}, {
            "lf t55xx view -f %s", "lf em 4x05 view -f %s", "lf em 4x50 view -v -f %s",
            "lf hitag view -v -f %s", "lf paxton view -f %s",
        }, 0
    },
    // Wiegand format unpackers (wiegand_formats.c)
    {"wiegand_decode", M_HEX, {""}, {"wiegand decode --raw %s"}, 64},
    // small data decoders: MAD (mifare/mad.c), Gallagher, Saflok, GDM config, MIFARE/MFP ACLs
    {
        "hf_decoders", M_HEX, {""}, {
            "mad decode -v --mad1 %s", "hf gallagher decode --data %s", "hf saflok decode -d %s",
            "hf mf gdmparsecfg -d %s", "hf mfp acl -d %s", "hf mf acl -d %s", "analyse nuid -d %s",
            "analyse dates -d %s",
        }, 256
    },
    // the command line itself (cmdparser.c dispatch + argtable3 option parsing) for the
    // offline decoders in allowed[] below; nothing on that list opens a file or a device
    {"cli", M_LINE, {""}, {"%s"}, 1024},
    // eMRTD (passport) offline dump: EF_COM, DG1 MRZ, DG2/5/7 images, DG11/12, SOD, CardAccess
    {
        "hf_emrtd_info", M_DIR,
        {"EF_COM.BIN", "EF_DG1.BIN", "EF_DG2.BIN", "EF_DG5.BIN", "EF_DG7.BIN", "EF_DG11.BIN", "EF_DG12.BIN", "EF_SOD.BIN"},
        {"hf emrtd info --dir %s"}, 0
    },
};

// LINE mode allow-list: a command line must start with one of these, followed by a space or
// its end. They only decode their arguments, so no input can reach the filesystem or a device.
// Options can come in any order, so a listed command must have no file option at all:
// `nfc decode` is left out because `nfc decode -d 00 -f <path>` would read any file (the
// nfc_decode target covers its -d path). `data num` is left out: any empty number trips UBSan
// in the vendored mbedtls bignum.c (NULL + 0 in mbedtls_mpi_read_string), which would drown
// every other finding.
static const char *const allowed[] = {
    "data asn1", "wiegand decode", "wiegand list", "mad decode", "hf mf acl",
    "hf mfp acl", "hf gallagher decode", "hf saflok decode", "hf mf gdmparsecfg", "hf jooki decode",
    "analyse lrc", "analyse crc", "analyse chksum", "analyse dates", "analyse a", "analyse nuid",
    "analyse units", "analyse regex", "analyse freq", "analyse lfsr",
};

static const struct target *T;
static pm3_device_t *dev;
static char path[4096];
static char *cmdbuf;

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc;
    (void)argv;
    for (size_t i = 0; i < sizeof(targets) / sizeof(targets[0]); i++) {
        if (strcmp(targets[i].name, PM3_TARGET) == 0) {
            T = &targets[i];
        }
    }
    if (T == NULL) {
        abort();
    }
    // Scratch dir under $TMPDIR; it also becomes $HOME so the client's preferences
    // file and ~/.proxmark3 tree land somewhere writable.
    const char *tmp = getenv("TMPDIR");
    char tmpl[4096];
    snprintf(tmpl, sizeof(tmpl), "%s/pm3fuzz.XXXXXX", (tmp && *tmp) ? tmp : "/tmp");
    if (mkdtemp(tmpl) == NULL) {
        abort();
    }
    snprintf(path, sizeof(path), "%s", tmpl);
    setenv("HOME", tmpl, 1);
    dev = pm3_open(NULL);
    if (dev == NULL) {
        abort();
    }
    g_session.incognito = true;  // no session log files
    cmdbuf = malloc(1 << 16);
    return 0;
}

static size_t count(const char *const *a, size_t max) {
    size_t n = 0;
    while (n < max && a[n] != NULL) {
        n++;
    }
    return n;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    size_t ncmds = count(T->cmds, 24), nexts = count(T->exts, 8);
    size_t ci = 0, ei = 0;
    if (T->mode == M_DIR) {
        char dir[4200], fn[4300];
        snprintf(dir, sizeof(dir), "%s/d", path);
        mkdir(dir, 0700);
        for (size_t i = 0; i < nexts; i++) {
            snprintf(fn, sizeof(fn), "%s/%s", dir, T->exts[i]);
            unlink(fn);
        }
        while (size >= 3) {
            size_t idx = data[0] % nexts, len = ((size_t)data[1] << 8) | data[2];
            data += 3;
            size -= 3;
            if (len > size) {
                len = size;
            }
            snprintf(fn, sizeof(fn), "%s/%s", dir, T->exts[idx]);
            FILE *f = fopen(fn, "wb");
            if (f == NULL || (len > 0 && fwrite(data, 1, len, f) != len)) {
                abort();
            }
            fclose(f);
            data += len;
            size -= len;
        }
        snprintf(cmdbuf, 1 << 16, T->cmds[0], dir);
        pm3_console(dev, cmdbuf, false, true);
        return 0;
    }
    if (ncmds > 1 || nexts > 1) {
        if (size == 0) {
            return -1;
        }
        ci = data[0] % ncmds;
        ei = (data[0] / ncmds) % nexts;
        data++;
        size--;
    }

    if (T->mode == M_FILE) {
        char fn[4200];
        snprintf(fn, sizeof(fn), "%s/in%s", path, T->exts[ei]);
        FILE *f = fopen(fn, "wb");
        if (f == NULL) {
            abort();
        }
        if (size > 0 && fwrite(data, 1, size, f) != size) {
            abort();
        }
        fclose(f);
        snprintf(cmdbuf, 1 << 16, T->cmds[ci], fn);
    } else if (T->mode == M_HEX) {
        if (size > T->max_len) {
            return -1;  // longer than the client's command line takes
        }
        char hex[2 * 2048 + 1];
        for (size_t i = 0; i < size; i++) {
            snprintf(hex + 2 * i, 3, "%02X", data[i]);
        }
        hex[2 * size] = 0;
        snprintf(cmdbuf, 1 << 16, T->cmds[ci], hex);
    } else {
        // one command line: no NUL, newline or ';' (the client's command separator)
        if (size > T->max_len || memchr(data, 0, size) || memchr(data, '\n', size) ||
                memchr(data, '\r', size) || memchr(data, ';', size)) {
            return -1;
        }
        memcpy(cmdbuf, data, size);
        cmdbuf[size] = 0;
        bool ok = false;
        for (size_t i = 0; i < sizeof(allowed) / sizeof(allowed[0]) && !ok; i++) {
            size_t n = strlen(allowed[i]);
            ok = strncmp(cmdbuf, allowed[i], n) == 0 && (cmdbuf[n] == 0 || cmdbuf[n] == ' ');
        }
        if (!ok) {
            return -1;
        }
        pm3_console(dev, cmdbuf, false, true);
        return 0;
    }
    // a row may chain commands with "; " (e.g. load, then list); run them in turn
    char *save = NULL;
    for (char *c = strtok_r(cmdbuf, ";", &save); c != NULL; c = strtok_r(NULL, ";", &save)) {
        while (*c == ' ') {
            c++;
        }
        pm3_console(dev, c, false, true);
    }
    return 0;
}
