"""python -m undo                               what is kept, and what changed since your starting point
python -m undo versions <file>               the kept versions of one file
python -m undo put-back <file> <version>     give the file this version again (asks first)
<file> is a full path. Nothing is put back without a yes. Works without the window."""
from __future__ import annotations

import sys
from pathlib import Path

from undo import compare
from undo.store import Store, UndoError


def _folders(store) -> dict:
    """{folder: newest snapshot} from the undo folder itself, so it also works when the settings are gone."""
    out = {}
    for text in store.folders():
        snap = store.newest(text)
        if snap:
            out[text] = snap
    return out


def _find(store, file: str) -> tuple:
    full = Path(file).absolute()
    for text in sorted(_folders(store), key=len, reverse=True):
        try:
            return Path(text), full.relative_to(text).as_posix()
        except ValueError:
            continue
    raise UndoError("This file is not in a folder that Shield keeps snapshots of.")


def main(argv=None, ask=input, store=None) -> int:
    argv, store = list(sys.argv[1:] if argv is None else argv), store or Store()
    try:
        if not argv:
            for folder, now in _folders(store).items():
                found = compare.changes(store.start(folder) or now, now)
                print(f"{folder}: {len(store.names(folder))} snapshots, the newest {now.when:%Y-%m-%d %H:%M}, {len(found)} file(s) different from the starting point")
                for c in found:
                    print(f"  {c.kind:8}{c.path}")
            return 0
        if argv[0] in ("versions", "put-back") and len(argv) == (2 if argv[0] == "versions" else 3):
            folder, path = _find(store, argv[1])
            kept = compare.versions(store, folder, path)
            if argv[0] == "versions":
                for when, k in kept:
                    print(f"{when:%Y-%m-%d %H:%M:%S}  " + (f"{k.sha[:12] or 'not kept'}  {k.size} bytes" if k else "gone"))
                return 0 if kept else 1
            match = {k.sha for _w, k in kept if k and k.sha and len(argv[2]) >= 6 and k.sha.startswith(argv[2].lower())}
            if len(match) != 1:
                raise UndoError("There is no such version. Look at: python -m undo versions <file>")
            shown = store.state_of(folder, path)
            if ask(f"Give {folder / path} the version {argv[2]} again? What it holds now is kept. (yes/no) ").strip().lower() not in ("y", "yes"):
                print("Nothing was changed.")
                return 1
            print(store.put_back(folder, path, match.pop(), shown))
            return 0
    except UndoError as exc:
        print(exc, file=sys.stderr)
        return 1
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
