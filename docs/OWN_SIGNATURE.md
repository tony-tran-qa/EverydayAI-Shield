# Your own signature (self-signed, self-recognised)

A way for you to say "I did this" or "I approved this" that no program can say for you, and to check it later on your own PC, without a company in between.

**State:** works (tried on a real PC on 2026-12-24). On another PC it counts as working after the button **Make my signature** on the card `own_signature` said "Your signature works". First use: the approvals in the AI Evidence tab. The table below says where else it fits.

## The question it answers

Something changed or was approved. Was it me, or a program that works for me? There are four kinds of answer, from weak to strong:

| | How it is known | What it proves | Where Shield uses it |
|---|---|---|---|
| 1 | **Written down** by the one who acted | that somebody wrote it | approvals with a number (A-0001) that an assistant wrote down |
| 2 | **Same content**, by its hash | *what* it is, byte for byte, not *who* did it | Undo: "exactly what you pushed, commit ..." |
| 3 | **Pressed in Shield** | that a button was pressed on this PC | the reviews and "Accept" with a reason |
| 4 | **Signed** with a key that needs your PIN, finger or face | that you were there and confirmed it | this |

A hash alone can never say who. A signature with a key in a file cannot either: every program that runs as you could use that file. So the key is made in Windows Hello, and Windows asks for your PIN, finger or face each time.

## How it works

1. Windows makes the key. Shield gets only the public half and keeps it in `EverydayAI\signatures\keys.json`.
2. A short text says what you approve and holds the SHA-256 of the thing. For many files there is one SHA-256 of the whole list, so **one signature is enough for all of them** and still every single file counts.
3. Windows asks for your PIN and signs exactly that text. Shield checks the signature at once and writes one line in `signatures.jsonl`. Each line holds the hash of the line before it.
4. At every scan the card `own_signature` checks all lines, and once a day that Windows still holds your key.

"By me or by the assistant, with my approval" is then: the assistant's changes are written down with the hash of each file and the approval's number (1), they are compared with what is there now (2), and you sign the list (4). What nobody wrote down and nobody signed is what is left to look at.

## What it does not prove

- **That it was a good idea.** It proves that you confirmed it, not that you read it or that it was right.
- **What you were thinking of.** The window of Windows does not name the thing that is signed. Shield shows it first. So give your PIN only when you just pressed a button that says it will be asked.
- **Anything on a PC that somebody else controls.** No signature made on a PC is better than that PC.
- **Who has your PIN.** Somebody who knows it can sign as you.

A new Windows, or a PIN that was reset, removes the key. Old signatures can still be checked. The button makes a new key. When a try stops after Windows made the key, the next press uses that key.

## Where else could it be used?

It fits where all four are true:

1. a **person** decides, not a program,
2. the thing is **fixed** and has a hash (a file, a list, a text),
3. somebody **relies on it later**,
4. it is **rare**: a few times a day at most. If the PIN is asked all the time, people stop looking, and then it proves nothing.

| Where | Fits? | What would be signed | What it would add |
|---|---|---|---|
| **Undo:** Start from now | yes, next | the list of all files with their hashes | "This is how I left it", also for files that git does not have |
| **Approvals** (A-0001 ...) written down by an assistant | **done** | all lines open on the page, word for word | From "reported" to "these are my words" |
| **A check file you add** (`approve_check.py`) | yes | the SHA-256 of the file | It runs with your rights at every scan |
| **Accepted** extensions, ports, accounts, MCP servers and tools | yes | the list after a change | An entry that you did not make shows |
| **Settings that switch protection off** | yes | the changed settings | The same |
| **Your own scheduled tasks** | **done** | the task and the content of every script behind it | A script that is changed later shows. A name and a folder in the settings do not tell that |
| **Your own products** explaining what they do | **done** | which product may explain which websites | See [Sign-And-Recognize](SIGN_AND_RECOGNIZE.md) |
| **Sending data to an AI service** by a routine | yes | which program, what, where to, until when | A standing permission that cannot be written by the program that uses it |
| **A release** | yes | the hash of the commit | git can also sign commits and tags itself |
| Logs, scan results, the AI Activity log | no | | A program writes them all day; the hash chain is the right tool |
| Answers from bulletins | no | | They come from public sources and are checked there |
| Saving or committing each change | no | | Too often. Sign the list at the end of the work |

## Adding it somewhere

```python
from own_signature.book import Book, digest_of
signed, seconds = Book().sign("undo_start", "My project Demo as it is now, 412 files", things={path: sha256})
Book().things_for("undo_start")                        # {path: SHA-256} of all that is signed; {} when the book is not in order
Book().signed_for("undo_start", digest_of(now))        # the signature for exactly this list, or None
```

Show the text and the thing in Shield's own window first. Treat "None" as "not signed", never as an error to pass over. Do not make a program wait for a signature that can be asked at the end of the day.

## Where the ideas come from

- [Agent-Trail](https://github.com/ramgubbala333-byte/Agent-Trail): an approval is for one digest; anything else needs a new one.
- [in-toto, AI change provenance](https://github.com/in-toto/attestation/pull/601): grades of evidence, and "not known" is said as such, never as "in order".
- [AI Agents for Beginners, lesson 18](https://github.com/microsoft/ai-agents-for-beginners/blob/main/18-securing-ai-agents/README.md): the key of the approver and the record of the agent are two different things.
- [hello-approval](https://github.com/AviBackToBlack/hello-approval): Windows Hello for signing git commits.
- [dsh-human-intent](https://github.com/guhanfei-ai/dsh-human-intent): the person signs the hash of the exact action.
- [git-ai](https://github.com/git-ai-project/git-ai): the assistant reports which lines it wrote; nobody guesses.

Shield's part is its own code and needs nothing to install.

## Data and size

On this PC only. About 1 KB for each signature, so 5 a day are about 2 MB in a year. The book is evidence and is never shortened by a program. To stop: set `"enabled": false` for `own_signature`. The key stays in Windows until you remove it.
