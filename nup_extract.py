#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
nup_extract.py - estrattore per container .nup (formato NUP v1, vedi docs/SPEC.md).

Uso:
  python3 nup_extract.py FILE.nup                      # estrae tutto in ./FILE_estratto
  python3 nup_extract.py extract FILE.nup -o CARTELLA  # estrae in una cartella scelta
  python3 nup_extract.py extract FILE.nup --package 0  # estrae solo il pacchetto 0
  python3 nup_extract.py info    FILE.nup              # metadati e pacchetti
  python3 nup_extract.py list    FILE.nup              # albero dei file
  python3 nup_extract.py verify  FILE.nup              # controlla tutti gli hash

Richiede Python 3.8+ e, per i file compressi (zstd):  pip3 install zstandard
"""

import argparse
import hashlib
import mmap
import os
import re
import struct
import sys
import types

# ---------------------------------------------------------------- costanti (SPEC.md)

MAJOR_VERSION = 1
HEADER_SIZE = 0x80
EXTENT_ALIGN = 16
NO_DIR = 0xFFFFFFFF

CODEC_RAW = 0
CODEC_ZSTD = 1

KIND_BASE = 0
KIND_UPDATE = 1
KIND_ADDON = 2
KIND_ADDON_UPDATE = 3
KIND_SYSTEM = 4
KIND_NAMES = {
    KIND_BASE: "base",
    KIND_UPDATE: "update",
    KIND_ADDON: "addon",
    KIND_ADDON_UPDATE: "addon_update",
    KIND_SYSTEM: "system",
}
PKG_FLAG_STANDALONE_UPDATE = 0x01

TLV_TITLE_NAME = 0x0005
TLV_PUBLISHER = 0x0006
TLV_DISPLAY_VERSION = 0x0004
TLV_BUILD_ID = 0x0007
TLV_SOURCE_DUMP = 0x0008
TLV_LOCALIZED_TITLES = 0x0009

# Strutture binarie, little-endian (SPEC.md §2-§5)
SUPER_S = struct.Struct("<4sHHQQ32sQQII16s32s")   # 0x80 byte
TOC_HEAD_S = struct.Struct("<4sIQQQQQ")           # 0x30 byte
PKG_S = struct.Struct("<QIIIIBBHIQI20x")          # 0x40 byte
DIR_S = struct.Struct("<IIIIQ")                   # 0x18 byte
FILE_S = struct.Struct("<IIQQQ32sBBH12x")         # 0x50 byte
TLV_S = struct.Struct("<HHI")                     # 0x08 byte

assert SUPER_S.size == HEADER_SIZE
assert PKG_S.size == 0x40 and DIR_S.size == 0x18 and FILE_S.size == 0x50


class NupError(Exception):
    """Dati NUP non validi o non conformi."""


# ---------------------------------------------------------------- utilità

def human(n):
    if n < 1024:
        return f"{n} B"
    x = float(n)
    for unit in ("KB", "MB", "GB", "TB"):
        x /= 1024
        if x < 1024 or unit == "TB":
            return f"{x:.2f} {unit}"


def version_str(v):
    return f"{v >> 16}.{(v >> 8) & 0xFF}.{v & 0xFF}"


def safe_name(raw):
    """Nome sicuro per il file system: niente separatori, niente '..'."""
    s = raw.decode("utf-8", "replace")
    s = re.sub(r'[\\/:*?"<>|\x00-\x1f]', "_", s)
    if s in ("", ".", ".."):
        s = "_"
    return s


def decode_localized(payload):
    """TLV 0x0009/0x000A: sequenza di (lingua, dato). Ritorna {lingua: bytes}."""
    out = {}
    pos = 0
    try:
        while pos < len(payload):
            ln = payload[pos]
            pos += 1
            lang = payload[pos:pos + ln]
            pos += ln
            (dl,) = struct.unpack_from("<I", payload, pos)
            pos += 4
            data = payload[pos:pos + dl]
            pos += dl
            if ln == 0 or len(data) != dl:
                break
            out[lang.lower().decode("ascii", "replace")] = data
    except struct.error:
        pass
    return out


# ---------------------------------------------------------------- lettore

class Nup:
    def __init__(self, path):
        self.path = path
        self.buf = None
        self._fh = open(path, "rb")
        try:
            size = os.fstat(self._fh.fileno()).st_size
            if size < HEADER_SIZE:
                raise NupError("file troppo piccolo per essere un .nup")
            self.buf = mmap.mmap(self._fh.fileno(), 0, access=mmap.ACCESS_READ)
            self._parse(size)
        except BaseException:
            self.close()
            raise

    def close(self):
        if self.buf is not None:
            try:
                self.buf.close()
            except Exception:
                pass
            self.buf = None
        self._fh.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    # -- validazione superblocco e TOC --

    def _parse(self, size):
        (magic, header_size, _hv, toc_offset, toc_size, toc_sha, blob_offset,
         file_size, pkg_count, flags, uuid, reserved) = SUPER_S.unpack_from(self.buf, 0)

        if magic[:3] != b"NUP":
            raise NupError("firma NUP mancante: il file non è un .nup")
        if magic[3] != MAJOR_VERSION:
            raise NupError(f"versione del formato non supportata: {magic[3]}")
        if header_size < HEADER_SIZE:
            raise NupError("header_size non valido")
        if reserved != bytes(32):
            raise NupError("superblocco: campi riservati non a zero")
        if flags != 0:
            raise NupError(f"superblocco: flag sconosciuti {flags:#x}")
        if file_size != size:
            raise NupError(f"file_size dichiarato {file_size} diverso dalla dimensione reale {size} (file troncato?)")
        if toc_offset < HEADER_SIZE or toc_offset + toc_size > size:
            raise NupError("TOC fuori dai limiti del file")
        if blob_offset < toc_offset + toc_size or blob_offset > size:
            raise NupError("regione dei blob non valida")
        if blob_offset % EXTENT_ALIGN:
            raise NupError("blob_offset non allineato a 16 byte")
        if pkg_count < 1:
            raise NupError("il container non ha pacchetti")

        toc = self.buf[toc_offset:toc_offset + toc_size]
        if hashlib.sha256(toc).digest() != toc_sha:
            raise NupError("hash SHA-256 del TOC non corrisponde: file corrotto o alterato")

        self.file_size = file_size
        self.uuid = uuid.hex()
        self.blob_offset = blob_offset
        self._parse_toc(toc, pkg_count)
        self._check_bounds(size, blob_offset)

    def _parse_toc(self, toc, pkg_count):
        magic, n_pkg, n_dir, n_file, pool_off, pool_size, _r = TOC_HEAD_S.unpack_from(toc, 0)
        if magic != b"TOC\x01":
            raise NupError("magic del TOC non valido")
        if n_pkg != pkg_count:
            raise NupError("numero di pacchetti diverso tra superblocco e TOC")
        need = TOC_HEAD_S.size + n_pkg * PKG_S.size + n_dir * DIR_S.size + n_file * FILE_S.size
        if len(toc) < need:
            raise NupError("TOC troncato")
        if pool_off < need or pool_off + pool_size > len(toc):
            raise NupError("string pool fuori dai limiti del TOC")

        self.pool = toc[pool_off:pool_off + pool_size]
        self.dir_count = n_dir
        self.file_count = n_file

        pos = TOC_HEAD_S.size
        self.packages = []
        for i in range(n_pkg):
            (title_id, root, exefs, romfs, version, kind, pflags, r1, r2,
             meta_off, meta_size) = PKG_S.unpack_from(toc, pos)
            pos += PKG_S.size
            if kind >= len(KIND_NAMES):
                raise NupError(f"pacchetto {i}: tipo sconosciuto {kind}")
            if r1 or r2:
                raise NupError(f"pacchetto {i}: campi riservati non a zero")
            if pflags & ~PKG_FLAG_STANDALONE_UPDATE:
                raise NupError(f"pacchetto {i}: flag sconosciuti {pflags:#x}")
            self.packages.append(types.SimpleNamespace(
                index=i, title_id=title_id, root=root, exefs=exefs, romfs=romfs,
                version=version, kind=kind, kind_name=KIND_NAMES[kind], flags=pflags,
                meta_off=meta_off, meta_size=meta_size))

        self.dirs = []  # (nome, primo_figlio, numero_figli)
        for _ in range(n_dir):
            n_off, n_len, first, count, _r = DIR_S.unpack_from(toc, pos)
            pos += DIR_S.size
            self.dirs.append((self._pool_str(n_off, n_len), first, count))

        self.files = []  # (nome, size, sha256, extent_off, extent_size, codec)
        for _ in range(n_file):
            n_off, n_len, size, eoff, esz, sha, codec, cflags, _r = FILE_S.unpack_from(toc, pos)
            pos += FILE_S.size
            if codec not in (CODEC_RAW, CODEC_ZSTD):
                raise NupError(f"codec sconosciuto {codec}")
            if cflags:
                raise NupError(f"codec_flags sconosciuti {cflags:#x}")
            # File di dimensione zero: anche se i campi extent non sono a zero
            # (contrario allo spec) il contenuto è vuoto, quindi si estrae un file vuoto.
            if size and esz == 0:
                raise NupError("file con dimensione non zero ma extent vuoto")
            self.files.append((self._pool_str(n_off, n_len), size, sha, eoff, esz, codec))

        slot_bytes = pool_off - pos
        if slot_bytes < 0 or slot_bytes % 4:
            raise NupError("array dei figli non allineato a 4 byte")
        self.children = struct.unpack_from(f"<{slot_bytes // 4}I", toc, pos) if slot_bytes else ()

    def _pool_str(self, off, ln):
        if off + ln > len(self.pool):
            raise NupError("riferimento a stringa fuori dalla string pool")
        return self.pool[off:off + ln]

    def _check_bounds(self, size, blob_offset):
        for name, fsize, _sha, eoff, esz, _codec in self.files:
            if fsize == 0:
                continue
            if eoff < blob_offset or eoff + esz > size:
                raise NupError(f"extent fuori limiti per {name!r}")
            if eoff % EXTENT_ALIGN:
                raise NupError(f"extent non allineato per {name!r}")

        used = 0
        for name, first, count in self.dirs:
            if first + count > len(self.children):
                raise NupError(f"intervallo di figli fuori limiti per la cartella {name!r}")
            used += count
        if used != len(self.children):
            raise NupError("slot dei figli non coerenti")

        for p in self.packages:
            if p.root >= self.dir_count:
                raise NupError(f"pacchetto {p.index}: root fuori limiti")
            for d in (p.exefs, p.romfs):
                if d != NO_DIR and d >= self.dir_count:
                    raise NupError(f"pacchetto {p.index}: cartella exefs/romfs fuori limiti")
            if p.meta_size and p.meta_off + p.meta_size > size:
                raise NupError(f"pacchetto {p.index}: blocco meta fuori limiti")

        has_base = any(p.kind == KIND_BASE for p in self.packages)
        for p in self.packages:
            if p.kind == KIND_UPDATE and not has_base and not (p.flags & PKG_FLAG_STANDALONE_UPDATE):
                raise NupError(f"pacchetto {p.index}: update senza base e senza flag standalone")

    # -- albero --

    def children_of(self, d):
        """Yield (è_cartella, indice, nome_grezzo) per i figli della cartella d."""
        _, first, count = self.dirs[d]
        for slot in range(first, first + count):
            cid = self.children[slot]
            if cid >= self.dir_count:
                fi = cid - self.dir_count
                if fi >= self.file_count:
                    raise NupError("nodo file fuori limiti")
                yield False, fi, self.files[fi][0]
            else:
                yield True, cid, self.dirs[cid][0]

    def walk_files(self, root, prefix=()):
        """Lista (indice_file, parti_percorso) di tutti i file sotto la cartella root."""
        out = []
        seen = set()
        stack = [(root, tuple(prefix))]
        while stack:
            d, pre = stack.pop()
            if d in seen:
                raise NupError("ciclo nella struttura delle cartelle")
            seen.add(d)
            for is_dir, idx, name in self.children_of(d):
                nm = safe_name(name)
                if is_dir:
                    stack.append((idx, pre + (nm,)))
                else:
                    out.append((idx, pre + (nm,)))
        return out

    def file_name(self, fi):
        return self.files[fi][0].decode("utf-8", "replace")

    # -- metadati --

    def meta(self, pkg):
        """Lista (tipo, payload) dei record TLV del pacchetto."""
        out = []
        if not pkg.meta_size:
            return out
        block = self.buf[pkg.meta_off:pkg.meta_off + pkg.meta_size]
        pos = 0
        while pos + TLV_S.size <= len(block):
            t, _r, size = TLV_S.unpack_from(block, pos)
            if pos + TLV_S.size + size > len(block):
                raise NupError("record TLV oltre il blocco meta")
            out.append((t, block[pos + TLV_S.size:pos + TLV_S.size + size]))
            pos += TLV_S.size + size
        return out

    # -- contenuto --

    def read(self, fi):
        """Legge e decomprime il file fi. Non controlla l'hash (lo fa il chiamante)."""
        _name, size, _sha, eoff, esz, codec = self.files[fi]
        if size == 0:
            return b""
        comp = self.buf[eoff:eoff + esz]
        if len(comp) != esz:
            raise NupError("lettura troncata")
        if codec == CODEC_RAW:
            data = comp
        else:
            try:
                import zstandard
            except ImportError:
                raise NupError("serve il modulo zstandard: esegui  pip3 install zstandard")
            data = zstandard.ZstdDecompressor().decompress(comp, max_output_size=size)
        if len(data) != size:
            raise NupError(f"dimensione decompressa errata: {len(data)} invece di {size}")
        return data


# ---------------------------------------------------------------- comandi

def cmd_info(nup):
    print(f"File:        {nup.path}")
    print(f"Dimensione:  {human(nup.file_size)}")
    print(f"UUID:        {nup.uuid}")
    print(f"Pacchetti:   {len(nup.packages)}")
    for p in nup.packages:
        meta = {}
        for t, payload in nup.meta(p):
            meta[t] = payload
        n_files = len(nup.walk_files(p.root))
        print(f"\n[{p.index}] {p.kind_name}  title_id={p.title_id:016X}  versione={version_str(p.version)}")
        if TLV_TITLE_NAME in meta:
            print(f"    Nome:        {meta[TLV_TITLE_NAME].decode('utf-8', 'replace')}")
        if TLV_PUBLISHER in meta:
            print(f"    Editore:     {meta[TLV_PUBLISHER].decode('utf-8', 'replace')}")
        if TLV_DISPLAY_VERSION in meta:
            print(f"    Versione:    {meta[TLV_DISPLAY_VERSION].decode('utf-8', 'replace')}")
        if TLV_BUILD_ID in meta:
            print(f"    Build ID:    {meta[TLV_BUILD_ID].hex().upper()}")
        if TLV_SOURCE_DUMP in meta:
            print(f"    Sorgente:    {meta[TLV_SOURCE_DUMP].decode('utf-8', 'replace')}")
        if TLV_LOCALIZED_TITLES in meta:
            for lang, name in decode_localized(meta[TLV_LOCALIZED_TITLES]).items():
                print(f"    Titolo [{lang}]: {name.decode('utf-8', 'replace')}")
        print(f"    ExeFS: {'sì' if p.exefs != NO_DIR else 'no'}   RomFS: {'sì' if p.romfs != NO_DIR else 'no'}"
              f"   File: {n_files}")


def cmd_list(nup):
    for p in nup.packages:
        print(f"\n[{p.index}] {p.kind_name}  title_id={p.title_id:016X}  versione={version_str(p.version)}")
        _print_tree(nup, p.root, "    ", set())


def _print_tree(nup, d, indent, seen):
    if d in seen:
        print(indent + "[ciclo]")
        return
    seen.add(d)
    for is_dir, idx, name in nup.children_of(d):
        nm = safe_name(name)
        if is_dir:
            print(f"{indent}{nm}/")
            _print_tree(nup, idx, indent + "  ", seen)
        else:
            _n, size, _s, _o, _e, codec = nup.files[idx]
            kind = "zstd" if codec == CODEC_ZSTD else "raw"
            print(f"{indent}{nm}  ({human(size)}, {kind})")


def cmd_verify(nup):
    errors = 0
    total = nup.file_count
    for fi in range(total):
        try:
            data = nup.read(fi)
            if hashlib.sha256(data).digest() != nup.files[fi][2]:
                errors += 1
                print(f"HASH NON VALIDO: {nup.file_name(fi)}")
        except NupError as e:
            errors += 1
            print(f"ERRORE: {nup.file_name(fi)}: {e}")
        if (fi + 1) % 100 == 0 or fi + 1 == total:
            print(f"  controllati {fi + 1}/{total}", end="\r")
    print()
    if errors:
        print(f"Verifica FALLITA: {errors} problemi su {total} file")
        return 1
    print(f"Verifica OK: {total} file integri (SHA-256)")
    return 0


def build_plan(nup, package):
    """Elenco (indice_file, parti_percorso) da estrarre, come nel lettore Python di riferimento."""
    if package is not None:
        if not 0 <= package < len(nup.packages):
            raise NupError(f"pacchetto {package} inesistente (ce ne sono {len(nup.packages)})")
        return nup.walk_files(nup.packages[package].root)

    plan = []
    single = len(nup.packages) == 1
    for p in nup.packages:
        if single:
            prefix = ()
        elif p.kind == KIND_BASE:
            prefix = ("base",)
        elif p.kind == KIND_UPDATE:
            prefix = ("updates", str(p.version))
        elif p.kind in (KIND_ADDON, KIND_ADDON_UPDATE):
            prefix = ("dlc", f"{p.title_id:016x}", str(p.index))
        else:
            prefix = (f"pkg_{p.index}_{p.kind_name}",)
        plan.extend(nup.walk_files(p.root, prefix))
    return plan


def cmd_extract(nup, dest, package, verify):
    plan = build_plan(nup, package)
    os.makedirs(dest, exist_ok=True)

    total = len(plan)
    written = 0
    errors = []
    for n, (fi, parts) in enumerate(plan, start=1):
        rel = os.path.join(*parts)
        try:
            data = nup.read(fi)
            if verify and hashlib.sha256(data).digest() != nup.files[fi][2]:
                raise NupError("SHA-256 non corrisponde, file non scritto")
        except NupError as e:
            errors.append(f"{rel}: {e}")
            print(f"[{n}/{total}] ERRORE {rel}: {e}")
            continue
        out = os.path.join(dest, rel)
        os.makedirs(os.path.dirname(out), exist_ok=True)
        with open(out, "wb") as fh:
            fh.write(data)
        written += len(data)
        print(f"[{n}/{total}] {rel} ({human(len(data))})")

    print(f"\nEstratti {total - len(errors)} file, {human(written)}, in: {os.path.abspath(dest)}")
    if errors:
        print(f"Attenzione: {len(errors)} file non estratti per errori (vedi sopra).")
        return 1
    return 0


# ---------------------------------------------------------------- main

COMMANDS = ("info", "list", "extract", "verify")


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    # Forma abbreviata: "nup_extract.py FILE.nup" equivale a "extract FILE.nup"
    if argv and argv[0] not in COMMANDS and argv[0] not in ("-h", "--help"):
        argv.insert(0, "extract")

    ap = argparse.ArgumentParser(description="Estrae e ispeziona container .nup (NUP v1).")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("info", help="mostra metadati e pacchetti").add_argument("file")
    sub.add_parser("list", help="mostra l'albero dei file").add_argument("file")
    sub.add_parser("verify", help="controlla gli hash di tutti i file").add_argument("file")

    ex = sub.add_parser("extract", help="estrae il contenuto")
    ex.add_argument("file")
    ex.add_argument("-o", "--output", help="cartella di destinazione (predefinita: FILE_estratto)")
    ex.add_argument("--package", type=int, default=None,
                    help="estrae solo il pacchetto con questo indice (vedi 'info')")
    ex.add_argument("--no-verify", action="store_true",
                    help="non controlla l'SHA-256 di ogni file (più veloce)")

    args = ap.parse_args(argv)

    if not os.path.isfile(args.file):
        print(f"File non trovato: {args.file}", file=sys.stderr)
        return 2

    try:
        with Nup(args.file) as nup:
            if args.cmd == "info":
                cmd_info(nup)
                return 0
            if args.cmd == "list":
                cmd_list(nup)
                return 0
            if args.cmd == "verify":
                return cmd_verify(nup)
            # extract
            dest = args.output
            if dest is None:
                base = os.path.splitext(os.path.basename(args.file))[0]
                dest = f"{base}_estratto"
            return cmd_extract(nup, dest, args.package, verify=not args.no_verify)
    except NupError as e:
        print(f"Errore: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
