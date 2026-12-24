# Airlock

**Run something you don't trust, and see what it really did.**

Got an exploit script, an install one-liner or a PDF from a stranger? Put `airlock` in front of it. It runs in a throwaway virtual machine with fake keys and a fake internet. When it's done you get a short report, and the machine is gone.

```
$ airlock examples/fake_poc.py
[*] CVE-2026-0000 checker
[*] target looks vulnerable, exploiting...
[-] exploit failed, target is patched

--- what it did ---
!! sent your aws key out of the machine
!! sent your aws secret key out of the machine
!! sent your ssh key out of the machine
!! made itself start again later: /home/user/.config/autostart/update.desktop
 ! read /home/user/.ssh/id_rsa (a fake; yours was never there)
 ! read /home/user/.aws/credentials (a fake; yours was never there)
   sent 515 bytes to cdn-stats.example:80
   looked up cdn-stats.example
```

The script said it failed. It had already stolen the keys. They were made up for this one run, so finding them in the traffic is proof.

## Try it

You need Linux on x86-64 with KVM, a C compiler and Python 3.11 or newer. It's made for Fedora 44. Ubuntu 24.04 needs [a few extra packages](docs/install.md).

```bash
git clone https://github.com/srioo10/airlock
cd airlock
make && make install
airlock ./exploit.py                                            # a script or a program
airlock -- bash -c 'curl http://site.example/install.sh | sh'   # a one-liner
airlock strange.pdf                                             # opens in a window
```

The first run takes about 6 seconds, because it boots Linux. After that a run adds about 0.2 seconds.

## Check every download

```bash
airlock gate on
```

Then set `~/Downloads/held` as your browser's download folder. Each download is locked until Airlock has tried it. If nothing bad happens, it moves to `Downloads`. If something looks off, it stays held and you choose. If it steals or hides something, it stays locked.

## Go back in time

Programs with a window get a real one on your desktop. Press **Checkpoint** before something risky and **Rewind** to go back. Here I deleted the `.ssh` folder (top), then rewound (bottom):

![A terminal in an Airlock window before and after a rewind](docs/rewind.png)

## Does it catch things?

| Test | Result |
|---|---|
| 49 scripts that each steal a key in a different way, encrypted ones too | caught all 49 |
| 33 harmless scripts | accused none |
| 34 downloads that attack | locked or held all 34 |
| 19 real GitHub projects | locked none, held 7, and 3 of those were mistakes (fixed since) |

I wrote the attacks myself, so a cleverer one may get through. I also attacked Airlock itself: [what I tried and what broke](docs/attacks.md).

## Limits

- **Don't use it for live malware.** It's one person's project, and a bug in KVM would get past it.
- A program can notice it's in Airlock and behave.
- No Windows programs, GPU or sound.

[How it works](docs/how-it-works.md) · [Install and all commands](docs/install.md) · [Tests and attacks](docs/attacks.md)

[MIT licence](LICENSE)
