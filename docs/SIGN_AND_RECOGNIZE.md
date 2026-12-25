# Sign-And-Recognize

One product cannot always tell what another one is doing. Then it does not guess: the product that did it signs for it, and the other one recognises the signature.

## The example it was made for

Network Beaconing sees `python.exe` connected to a website that it does not know. It could be your own program, or something bad: from outside both look the same. With Sign-And-Recognize your program leaves a signed note, and the card says: `[ok] JobGuard signed for it, and Windows confirms the program: web.archive.org (old copies of a company's site)`.

## How it works

1. **The product asks.** It copies one file (`products/sign_and_recognize.py`, no dependencies) and says its name, its folder, the websites, and why.
2. **You answer, once.** The card `product_notes` turns yellow. **Recognize a product...** opens the window for all signatures and shows what it asks for. After **Sign**, Windows asks for your PIN. **No** ends the question until it asks for something else, and what you signed can be taken back there. That is [your own signature](OWN_SIGNATURE.md) under the permit: name, folder, websites and the product's key. None of them can be changed without your PIN. When the product wants more later, it asks again.
3. **The product signs each connection**, right before it makes it: time, process number, website, reason. No PIN, no waiting.
4. **Shield recognises it** when all of this is true: the permit is as you signed it, the seal is right, the note is less than an hour old, and the website is one that you allowed.
5. **Windows confirms it.** Shield asks Windows, not the product, which process owns the connection and what it was started from. It must be the process in the note, started from the product's own folder before the note was written. A note from any other program explains nothing and is shown.

So three know each other: you signed for the product, the product signs for what it does, and Windows confirms that it is the product.

```python
from sign_and_recognize import Product
me = Product("JobGuard", hosts=["web.archive.org"], why="looks up companies")
me.did("web.archive.org", "old copies of a company's site")
```

`hosts=["*"]` asks for any website, for a product that visits sites which are not known beforehand. It still names each one.

## What it proves, and what it does not

- **Your part is strong:** which products are recognised, and for which websites, counts only with your own signature, and Windows makes that only after your PIN.
- **The product's part is teamwork, not a lock.** It says which product did it, so you do not have to look it up. Name as few websites as possible in a permit, and use `*` only for a product that cannot know them beforehand.
- **It opens nothing.** A permit gives no program access to anything. It only changes a yellow line to a known one.
- **A suspicious site is always reported,** with or without a note.
- **No note is no alarm by itself:** the connection is then judged as before.

## Rules for a product

- Start it from its own folder: `python -m product` in the project folder, `python path\to\product\main.py`, or its own .exe. Code given in the command line itself (`python -c`) cannot be recognised.
- `did` never raises an error. It writes one note at a time, also when several threads or programs of the product work at once, and waits half a second at most for another writer. On a PC without Shield it does nothing.
- Give the name of the website, never the full address: an address can hold what you searched for.
- One permit for one product. Do not share a key.

## The same for a chat of an AI tool

A chat runs commands, not connections, and it has no key of its own. So here you sign the limits, and Shield reads each command against them.

1. **The chat asks:** `python -m chat_permits --name "My chat" --delete C:\\Work\\Demo\\build --program demo-app --days 7 --why "builds the demo"`. This allows nothing.
2. **You answer on the card Command Approvals**, with **Sign what a chat may do...** and one PIN. The text says how many of the commands that wait now would have been inside.
3. **From then on a command is quiet** when it names this chat (`# who: My chat | why: ...`), when every delete in it goes to one of the folders, and when every stop is about one of the programs, or about one that the command started itself.
4. **You can take it back** in the same window, without a PIN, or switch all of it off: `"recognize_signed_chats": false` for `command_approvals`. A newer permission for the same chat ends the one before. All of it stands in the signed book, so nothing next to it can bring an old one back.

What to know about it:

- **The name proves nothing.** Any program can write it. The limits are what counts, so allow no more than you would allow any AI tool on this PC.
- **Only deleting and stopping can be allowed ahead.** Publishing, installing, settings, sending data, administrator rights and your activity log always need their own yes.
- **What cannot be told for certain is reported:** a folder that is put together while the command runs, a value that is set twice, a process known only by its number, a command that was stored cut short.
- **Never covered, also inside a folder:** `.git`, `_backup`, `history`, `approvals`, `signatures`, and the folder itself.
- It reads text. A link that leads out of a folder is not followed.

## Where else it can be used

The same note can answer "who did this?" for other checks: a new listening port, a changed file, a new scheduled task, a program that was started. It fits when a check sees something it cannot explain, the product knows that it did it, and the check stays strict without a note.

## Data and size

`%USERPROFILE%\EverydayAI\products\<name>`: `request.json`, `permit.json`, `key`, and one file of notes a day. Notes are kept for 7 days, at most 4 MB a day (about 15,000 connections). Nothing leaves this PC. To stop recognising a product: delete its folder. To switch the card off: `"enabled": false` for `product_notes`.
