# How the test images are made

Everything here is harmless. The DNS server runs inside the test machine, in a network of its own, and the machine asks for names that are reserved for examples, like `example.com`. It has no way out to the internet.

You need QEMU and the cloud images of the systems. I worked on Windows, with QEMU in `dl/qemu/app`. On Linux the scripts take `qemu-system-x86_64` and `qemu-img` from the path.

1. For Debian put the image at `dl/debian13/debian-13-nocloud-amd64.qcow2` (11 and 12 the same way) and start it once with `LAB=13 python lab/make_ready.py`. It wants the kernel and the initrd of the image in `lab/run/d13/boot/boot`, copied out of the image.
2. For Ubuntu or Fedora put the cloud image at `dl/ubuntu24/disk.img` or `dl/fedora/disk.img`. Every system needs the symbol file of its kernel in `symbols/linux`. For Ubuntu it is in `sample/symbols/linux`, for Debian `get_kernel.py` makes it, and `btf2isf.py` makes one from the type data of a running kernel.
3. `LAB=13 python lab/scene_dns2.py` or `python lab/scene_dns2.py ubuntu24` asks the questions, saves four images and runs the plugin on each.
4. `python lab/score_dns2.py lab/run/dns2_d13` compares the output with the log of the DNS server and with systemd's own list. Without a folder it does that for the files in `results/`.

| Script | What it does |
|---|---|
| `scene_dns2.py` | 45 questions of different kinds and 600 names. Four images: full, after a flush, after a restart, and with a second systemd-resolved |
| `dns2_server.py`, `dns2_client.py` | the DNS server with its log, and the program that asks |
| `score_dns2.py` | every row against the log, and the cache against systemd's own list |
| `score_can_fail.py` | puts small errors in the output and counts how many the scorer notices |
| `dns_again.py` | runs the plugin's reading part again on saved process memory |
| `dns_holes.py` | takes pages away from that memory and checks that the plugin says less and nothing wrong |
| `make_dns_sample.py`, `check_dns_sample.py` | the sample in this repository, and its check |
