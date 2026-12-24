# Installing and using it

`mkroot.sh` fills the guest from programs already on your machine: Python, Perl, git, wget, nc and about 120 other things an install script expects. Windows need Xvfb inside the guest; on Fedora the build fetches it into `build/` without installing anything. It is made for Fedora 44, and the tests also pass with Ubuntu 24.04's programs (in a container, on Fedora's kernel). Ubuntu needs a few packages first, and a readable copy of the kernel:

```bash
sudo apt install gcc make python3 cpio curl openssl xvfb x11-xkb-utils libxtst6 xterm python3-gi gir1.2-gtk-4.0
sudo install -m644 /boot/vmlinuz-$(uname -r) ~/vmlinuz && export AIRLOCK_KERNEL=~/vmlinuz
```

PDFs don't open on Ubuntu, because its mupdf needs OpenGL.

PDFs don't open on Ubuntu, because its mupdf needs OpenGL.

## Commands

```bash
airlock ./exploit.py 10.0.0.1      # a script or a program
airlock -- bash -c 'curl http://site.example/install.sh | sh'
airlock strange.pdf                # opens in a window
airlock tool.zip                   # everything in it, also for a folder
airlock ./tool python3 main.py     # one command inside a folder
airlock --keep out/ ./build.sh     # copies the files it made into out/
airlock --json ./thing             # for scripts
airlock gate on                    # check every download, `off` to stop
airlock gate                       # what is held, and why
```

## Exit codes

| exit code | meaning |
|---|---|
| 0 | nothing bad seen |
| 1 | something bad was found |
| 2 | the command was typed wrong |
| 3 | it never started, so you know nothing about it yet: a missing file, a missing interpreter, Windows line endings |
| 4 | it opened a secret and sent something, and checking whether the two are related took too long, for example on a busy computer |
