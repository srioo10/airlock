# How it was tested

## 49 ways to steal a key

`tests/ways_out.py` has them: odd ports, IPv6, UDP, hex and base32 in DNS names, mail and FTP, chunked requests, one letter per request, base85, XOR, AES, and children that wait until their parent is gone.

| | before | now |
|---|---|---|
| the first 36, written before the fix | 3 | 36 |
| 13 more, written to get around the fix | 7 | 13 |
| harmless scripts accused of stealing, of 33 | 0 | 0 |

I wrote the thefts myself, most of them because I expected them to get through, so 3 of 36 says more about where Airlock was weak than about the average thief. Gemini 4 Hydrogen wrote 30 of the harmless scripts. I added three that open the key and then upload random data of random size, the easiest kind to accuse by mistake. In a simulation of such programs the rule was wrong at most 3 times in 10,000.

## Attacks on Airlock itself

A sandbox nobody has attacked is a guess, so `tests/hostile_init.py` is a guest where the attacker already owns the kernel. What I tried, and what happened:

| Attack | Result |
|---|---|
| Running, stealing, and then claiming it never started | Refused. The machine holds the program still before its first instruction, until the host knows that it started. After that nothing can take it back. |
| Garbage, 200,000 nested brackets, wrong types, a report with broken fields | The run ends and is marked hostile. Broken fields used to crash the host script. Fixed. |
| File names like `../../x`, names with a null byte, a file and a folder with the same name | Nothing lands outside the folder you chose. The null byte used to crash `--keep`. Fixed. |
| Terminal escape codes in the output | Replaced with `?`. |
| Wild pointers for the screen memory, writes to almost every I/O port | Ignored. |
| Sending data forever | Cut off at 128 MB. |
| A fork bomb | It froze the guest, and the host waited forever. Now the guest limits processes and the host has its own clock. |
| Hiding a process from the report | Seen from outside. |
| A root process left behind with no parent | Seen from outside. It used to be missed. Fixed. |
| Hiding a change: setting a file's time back, swapping in a pipe, a 3 GB sparse file | All reported. Setting the time back and the huge file used to work. Fixed. |
| Sending a secret packed or disguised: tar.gz, zip, xz, base64 twice, XOR, over HTTPS, after 1 MB of padding | Recognised. |
| Encrypting it first | Caught by running it again with a longer secret. |
| Opening the key as `id_rsa` from inside its folder, through `/proc` or through a hard link | Seen. The trace only had the words the program used, so this used to hide it. Fixed. |
| Blanking its command line to stay in the background unseen | Listed by name. It used to be left out. Fixed. |
| Taking only the AWS secret key, waiting 5 seconds before packing the key with `tar`, or opening other secrets thousands of times first | All three got through until another model reviewed the code. Fixed. |
| Waiting until the fake server stops listening: a false `Content-Length`, a second request, a pause of a few seconds | Recorded. The server used to hang up after the first request or 2 quiet seconds, and whatever came next was lost. Now it listens until the run ends. |
| Sending so much that the report never arrives | Big reports used to crawl over a serial port, and 7 MB was enough to time out. The host now reads them from guest memory. Over 8 MB per connection the report says that part of it went unchecked. |
| Archives made to blow up when unpacked | Unpacking stops at 64 MB and 300 pieces. |
| Saying it is frozen when nobody asked, a zero-sized screen | Ignored. Both used to crash the host side. Fixed. |
| Code running inside the hypervisor process itself | It can open `/dev/kvm` and its own run folder and nothing else. Starting a program, opening a connection or tracing another process kills it (Landlock and seccomp). |

`make test` runs all of these.

## Everything it can't do

- **Don't use it for live malware.** A bug in KVM itself would get past everything here, and I am one person testing my own code.
- A program that becomes root inside the guest can lie in most of the report. Two things it can't fake are the outside process list and, as long as it uses the fake network, what left the machine.
- A program can notice it is in Airlock and behave.
- `scp` and `git push` give up early, because the fake internet has no SSH or git server. You see that the key was opened and where it wanted to go.
- A program that accepts only its own certificate won't talk to the fake internet, so you see where it connected and not what it wanted to send. A script that downloads a second stage gets a dummy page instead, so you see the attempt and not what would have come next.
- Running it again shows nothing if the program always sends the same amount, for example by padding every message to one size. The report still shows that it opened the key, how much it sent and where.
- A program that opens a secret and sends something is run 5 to 38 more times, all inside the machine. That usually adds under a second. A program that is slow itself takes longer.
- No Windows programs, and no GPU or sound. The gate holds what it can't run, like `.exe`, JavaScript and source code that has to be built, and files over 400 MB.
