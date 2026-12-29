# SPDX-License-Identifier: GPL-3.0-or-later
"""What each client command can change: the data behind `risk.py`.

Commands are classified by their last word (`rdbl` reads, `wrbl` writes...). Those whose name is
misleading are listed in full. Whatever is missing here asks the user for confirmation.
"""

from __future__ import annotations

import re
from collections.abc import Container
from dataclasses import dataclass
from enum import StrEnum

from .cardmap import is_trailer
from .ntag import SYSTEM_PAGES


class Level(StrEnum):
    LOCAL = "local"  # does not touch the Proxmark
    READ = "read"  # reads the card or the device
    EMULATE = "emulate"  # emulates a card or relays signals
    WRITE = "write"  # can be written again, but what was there is lost
    IRREVERSIBLE = "irreversible"  # no way back, or it can leave the card useless
    BLOCKED = "blocked"  # has its own tool, or would break the session


def _words(text: str) -> frozenset[str]:
    return frozenset(text.split())


ONLY_BUTTON = "once started, only the Proxmark button can stop it early"

BLOCKED = {
    "quit": "it would close the session",
    "exit": "it would close the session",
    "ws": "it opens a web server with access to every command",
    "hw bootloader": "use pm5_flash",
    "hw connect": "the server looks after the port",
    "pm5 bwm upgrade": "use pm5_flash",
    "pm5 fpga upgrade": "use pm5_flash",
    "hf 15 sniff": "use pm5_sniff: only the button stops it",
    "hf iclass sniff": "use pm5_sniff: only the button stops it",
    "mqtt send": "it sends data to an external server",
    "mqtt receive": "it connects to an external server",
    "smart ccid": "the Proxmark would leave the server and become a card reader for the computer",
}

# Whole commands whose last word is misleading, with the reason to give if there is one
BY_NAME: dict[Level, dict[str, str]] = {
    Level.IRREVERSIBLE: {
        "pm5 factory": "--load overwrites the factory data",
        "smart upgrade": "it changes the firmware of the SIM reader",
        "usart btfactory": "it resets the Bluetooth module",
        "usart btpin": "it changes the PIN of the Bluetooth module",
        "pm5 bwm wifi off": "the module leaves the network, and joining it again takes the "
        "password; without the cable or Bluetooth, the Proxmark is out of reach",
        "pm5 bwm ble off": "without the cable or Wi-Fi, the Proxmark is out of reach",
        "pm5 bwm ble forget": "it has to be paired again, with the passkey",
        "script run": "a script can do anything",
        "mem wipe": "it erases the external memory",
        "mem spiffs wipe": "it erases the files in the external memory",
        "mem spiffs format": "it erases the files in the external memory",
        "hw tearoff": "it sets up a power cut halfway through the next write",
        "emv exec": "a transaction advances the counter of the bank card",
        "emv scan": "a transaction advances the counter of the bank card",
        "emv genac": "a transaction advances the counter of the bank card",
        "emv challenge": "it advances the state of the bank card",
        "emv intauth": "it advances the state of the bank card",
        "emv extauth": "it advances the state of the bank card",
        "emv complete": "it ends a transaction on the bank card",
        "hf gp auth": "failed attempts can lock some cards for good",
        "hf mfu tamper": "it configures tamper detection, which is one-time",
        "hf mfu fmauth": "the client itself warns that it can damage the card",
        "lf t55xx bruteforce": "the client warns that it can ruin tags without a password",
        "lf t55xx chk": "the client warns that it can ruin tags without a password",
        "lf t55xx recoverpw": "the client warns that it can ruin tags without a password",
        "hf iclass configcard": "it makes cards that reconfigure readers",
        "hf iclass legrec": "it writes to the card to recover the key",
        "hf iclass legbrute": "it writes to the card to recover the key",
        "hf fido make": "it creates a credential in the security key",
        "hf 14b tearoff": "it cuts the power halfway through a write",
        "hf ksx6924 init": "it starts a transaction on the payment card",
        "hf st25ta pwd": "it changes the password of the card",
        "hf fmcos key": "it writes keys to the card",
        "lf em 4x70 autorecover": "it writes to the tag to recover the key",
        "hf mfu chk": "trying passwords can lock an NTAG with an attempt limit for good",
        "hf mfu desbrute": "it writes trial keys to the tag",
        "hf mf restore": "it rewrites the keys and permissions of every sector",
        "hf mf gdmsetcfg": "a wrong configuration can seal the card for good",
        "hf mf gdmload": "it also changes the configuration of the card",
        "hf mf gchpwd": "without the new password the card cannot be used again",
        "hf mf wipe": "it rewrites the keys and permissions of every sector",
        "hf mf ndefformat": "it changes the keys and permissions of the sectors",
        "nfc mf cformat": "it changes the keys and permissions of the sectors",
        "hf mfp ndefformat": "it changes the keys and permissions of the sectors",
        "hf 14a ndefformat": "depending on the tag, it changes keys or writes one-time pages",
        "nfc type4a format": "depending on the tag, it changes keys or writes one-time pages",
        "hf mfp wrp": "it writes the keys and configuration of a new card",
        "hf mfu wipe": "it also overwrites the password and configuration pages",
        "hf ntag424 setconfig": "several of its options are one-way",
        "hf cipurse awrite": "it changes the access permissions of a file",
        "hf felica wrbl": "some FeliCa blocks hold keys or lock the card for good",
        "hf felica writev2": "some FeliCa blocks hold keys or lock the card for good",
        "hf fudan wrbl": "some blocks hold keys and permissions",
        "hf 14b restore": "the first blocks are one-time or counters",
        "lf em 4x05 restore": "it also writes the password and the configuration",
        "lf em 4x50 restore": "it also writes the protection word",
        "lf t55xx restore": "it also writes the configuration, and the password if there is one",
        "lf hitag restore": "it also writes keys and configuration, which has lock bits",
        "lf hitag hts restore": "it also writes keys and configuration, which has lock bits",
    },
    Level.WRITE: {
        "hw reset": "it restarts the Proxmark",
        "pm5 bwm wifi on": "it connects the module to Wi-Fi",
        "pm5 qc": "factory test",
        "hw standalone": "it starts standalone mode",
        "trace clear": "",
        "hw lcd": "",
        "hw lcdreset": "",
        "hf fido assert": "it advances the counter of the security key",
        "hf mf supercard": "",
        "pm5 icsd raw": "",
        "pm5 icsd init": "",
        "pm5 icsd clear": "",
        "hf goodisplay load": "",
        "hf waveshare load": "",
        "hf fido reg": "it registers a credential in the security key",
        "hf protectimus settime": "it changes the clock of the token",
        "hf protectimus timetravel": "it changes the clock of the token, and then sets it right",
        "hf 14a chaining": "",
        "smart pps": "",
    },
    Level.READ: {
        "auto": "",
        "hf mfu cauth": "",
        "hf mf gdmgetcfg": "",
        "hf mf gdmgethidblk": "",
        "hw break": "",
        "hf mf autopwn": "it tries and recovers keys",
        "hf iclass loclass": "",
        "pm5 rtttl": "it only makes sound",
        "hf mfdes test": "",
        "hf mf isen": "",
        "hf mf nack": "",
        "hf iclass sam": "",
        "hf mf sam": "",
        "hf mfdes sam": "",
        "hf seos sam": "",
        "hf plot": "",
        "hf protectimus otp": "",
        "hf 15 implant": "",
        "hf epa cnonces": "",
        "hf ksx6924 prec": "",
        "hf mf sen": "",
        "hf mf brute": "",
        "hf mfdes pc": "",
        "hf mfdes intauth": "",
        "hf mfdes verifycert": "",
        "hf mfdes vdesign": "",
        "lf em 4x05 brute": "",
        "lf em 4x50 brute": ONLY_BUTTON,
        "lf em 4x50 chk": ONLY_BUTTON,
        "lf em 4x50 login": "",
        "lf em 4x70 brute": "",
        "lf hitag crack2": ONLY_BUTTON,
        "smart brute": "",
    },
    Level.EMULATE: {
        "hf mf sim": "without -i it returns at once, and it only lasts until the session is idle",
        "lf hid brute": "",
        "lf awid brute": "",
        "lf em 410x brute": "",
        "lf indala brute": "",
        "hf 14b sim": "",
        "hf mfdes brutedamslot": "",
    },
    Level.LOCAL: {
        "hf cipurse default": "",
        "hf mfdes default": "",
        "hf mfdes etest": "",
        "lf indala altdemod": "",
        "lf t55xx config": "",
        "lf pcf7931 config": "",
        "lf em 4x05 clonehelp": "",
        "lf t55xx clonehelp": "",
    },
}

# Last word of the command. No verb is in two lists
VERBS = {
    Level.IRREVERSIBLE: _words("""
        gen3freeze personalize dangerraw tear countertear otptear blacktears commitp initp
        formatpicc formatall cfinalize pinverify pinchange pinreset pinunblock tidprovision
        tidsetauth tiderase tidsetcard tidsetuid tidcreatebin tidcreatedf tidcreaterec provision
        liberate migrate createmacfile chkey changekey chkeysettings chfilesettings chconf setkey
        protect passprotectafi passprotecteas slixprotectpage slixwritepwd slixprivacyenable
        slixprivacydisable slixeasenable slixeasdisable updkey updakey wrpwd unlock setpin erase
        deleteapp deletefile delete block unblock setmod makemfclicense createdelegateapp gdmsetsig
        purchase credit overdraft creditepurse incr crs createkeyfile authexternal changefs
        createmfcmapping clearrecfile wipe cwipe gdmwipe
    """),
    Level.WRITE: _words("""
        clone wrbl restore write wrpg awrite writev2 writebinary writerecord cwrite writeafi
        writedsfid encode ndefwrite ndefformat madwrite csetuid csetblk cload cformat gsetblk
        gload gchpwd gdmsetblk gdmsetcfg gdmsethidblk gdmsetuid gen3blk gen3uid setuid
        setconfig esetblk eload eclr ecfill encodehid amiibo create createfile createapp
        createvaluefile createrecordfile createdir value format modify append smart2nfc
        deviceconfig special config setmux dbg sethfthresh setlfdivisor powersave on off pairing
        forget txpower idle name setcap unplug vchg charge sleep mode timeout load upload remove
        rename copy mount unmount baudrate setclock fpgaoff clear pwrpwm start stop setdebugmode ant
        color hints emoji output resetmode managekeys tx txhex txrx send wrp
    """),
    Level.EMULATE: _words("""
        sim simaid tagsim litesim simask simfsk simpsk replay relay spoof antifuzz
    """),
    Level.READ: _words("""
        reader info dump view rdbl sniff read list auth chk fchk eview esave csave gsave test
        selftest ndefread watch search select rdpg rdsc rdmulti tune samples readv2 readbinary
        readrecord readrec aread cread pread bmap status scan detect check verify interrogate cuids
        enum findafi apdufind apdu bruteaid bruteisofid aids getuid getversion getaids getappnames
        getdelegateappinfo getfileids getfileisoids getfilesettings getkeysettings getkeyversions
        lsapp lsfiles freemem selectapp selectisofid getdata getfs gettt getsysstatus balance
        history discnodes rqresponse rqservice rqservicev2 rqspecver rqsyscode scsvcode liteauth
        litedump seacauth1 seacauth2 auth1 auth2 auth1v2 auth2v2 auth4 authinternal authsign aesauth
        aesgetuid nested darkside staticnested hardnested ginfo gview gdmgetblk cgetblk cgetsc cview
        egetblk egetsc ekeyprn ggetblk einfo ta tia ping version readmem decay freq cmdread
        resetread wakeup trace p1detect detectreader who rd bits fetch credential pacs adf gdf roca
        pse gpo reg cc pcsc atr mad st25taread rx rxhex tree probecmdcompat madread madverify nuid
        crc cksum desbrute analyze readerid session gdmgetsc gdmsave gdmview
    """),
    Level.LOCAL: _words("""
        help decode demod decrypt encrypt calc recover lookup keygen pwdgen crypto diversifykey
        unhash permutekey calcnewkey gdmparsecfg clonehelp crack2 autorecover cnonces etest vdesign
        asn1 acl lfsr chksum dates foo units verifycert msleep rem print action cvm diff keycheck
    """),
}
LEVEL_BY_VERB = {verb: level for level, verbs in VERBS.items() for verb in verbs}

# Groups that only work with what the client already has in memory
LOCAL_GROUPS = ("data ", "analyse ", "trace ", "prefs ", "wiegand ")

# Words in the help of a writing command that give away that there is no way back
WARNINGS = re.compile(
    r"irrevers|permanent|can(?:no|')t be undone|\bbrick|danger|one[- ]time prog|\botp\b|lock ?bits?"
    r"|\bfreeze",
    re.I,
)


@dataclass(frozen=True)
class UserBlocks:
    """Blocks of a card that only hold user data, and the option that picks the block to write.

    Any other block may hold locks, keys, counters or configuration.
    """

    option: str
    blocks: Container[int]


CLASSIC_USER_BLOCKS = frozenset(b for b in range(1, 256) if not is_trailer(b))

BLOCK_WRITES = {
    "hf 14b wrbl": UserBlocks("block", range(7, 128)),  # 0-4 are one-time, 5-6 counters
    "hf iclass restore": UserBlocks("first", range(6, 256)),
    "hf iclass wrbl": UserBlocks("blk", range(6, 256)),  # 1 is configuration, 3-4 keys
    "hf mf gdmsetblk": UserBlocks("blk", CLASSIC_USER_BLOCKS),
    "hf mf gdmsethidblk": UserBlocks("blk", range(8)),
    "hf mf wrbl": UserBlocks("blk", CLASSIC_USER_BLOCKS),
    "hf mfp wrbl": UserBlocks("blk", CLASSIC_USER_BLOCKS),
    "hf mfu wrbl": UserBlocks("block", frozenset(range(256)) - SYSTEM_PAGES),
    "hf topaz wrbl": UserBlocks("blk", range(1, 0x0D)),  # 0x0D-0x0F are reserved, locks and OTP
    "lf em 4x05 write": UserBlocks(
        "addr", {3, *range(5, 14)}
    ),  # 2 is the password, 4 configuration
    "lf em 4x50 wrbl": UserBlocks("block", range(3, 32)),  # 0-2: password, protection, control
    "lf em 4x70 write": UserBlocks("block", range(12, 16)),  # below: ID, lock bits, key and PIN
    "lf hitag aes wrpg": UserBlocks("seg", range(1, 8)),
    "lf hitag ht3 wrpg": UserBlocks("seg", range(1, 8)),
    "lf hitag hts wrbl": UserBlocks("page", range(4, 64)),
    "lf hitag htu wrbl": UserBlocks("page", range(0xFE)),
    "lf hitag wrbl": UserBlocks("page", range(4, 8)),
    "lf pcf7931 write": UserBlocks("blk", range(2, 8)),
    "lf t55xx write": UserBlocks("blk", range(1, 7)),  # 0 is configuration, 7 may be the password
}
# Options of the commands above that skip the client's checks or reach outside the user blocks
OVERRIDES = ("force", "pg1", "po", "sb", "tm")

# ISO 7816 instructions that only read: SELECT, READ BINARY/RECORD, GET DATA/RESPONSE
READ_INSTRUCTIONS = frozenset({0xA4, 0xB0, 0xB1, 0xB2, 0xB3, 0xCA, 0xCB, 0xC0})
PROPRIETARY_CLASSES = 0x80  # from this class on, each maker decides what the instructions do
EMV_GET_DATA = (0x80, 0xCA)  # also in GlobalPlatform
# First byte of the raw ISO 14443-A commands that only read or select
READ_14A = frozenset({0x1B, 0x26, 0x30, 0x39, 0x3A, 0x3C, 0x50, 0x52, 0x60})
# The same for Topaz: RALL, READ, READ8, RSEG and RID
READ_TOPAZ = frozenset({0x00, 0x01, 0x02, 0x10, 0x26, 0x52, 0x78})
