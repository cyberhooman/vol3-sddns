# sddns

A Volatility 3 plugin for people who investigate hacked Linux machines. It answers one question: which names did this machine look up?

Malware needs a server, and it often asks DNS where that server is. Some malware even hides stolen data in the names it asks for. [Symbiote](https://intezer.com/blog/new-linux-threat-symbiote/) sent stolen passwords out that way, as hex text in front of a domain. If nobody recorded the network traffic, that part of the story is usually gone.

On Ubuntu and Fedora one service does the lookups for the whole machine, systemd-resolved. It keeps the answers in its memory for up to two hours and doesn't write them to the disk. On a machine that still runs you can ask it with `resolvectl show-cache`. I found nothing that reads the same thing out of a memory image, so I made it.

This is the sample in this repository, an Ubuntu 24.04 machine with its normal settings. A harmless script asked for names the way malware does, and its list of names was deleted afterwards. All names and addresses are the ones that are reserved for examples.

```
$ vol -p plugins -f memory.raw linux.sddns --carve

Received  Name                                        Type   Result        Answer                 Source
16:01:42  mirror.example.org                          CNAME  answer        eu.mirror.example.org  cache
16:01:42  shop.example.com                            A      answer        198.51.100.20          cache
16:01:49  cdn-status.example.net                      A      answer        203.0.113.77           cache
16:01:49  job.cdn-status.example.net                  TXT    answer        "next=300 run=none"    cache
16:01:49  01.75736572732e637376.data.example.net      A      answer        203.0.113.1            cache
16:01:49  02.3420726f77732073656e74.data.example.net  A      answer        203.0.113.1            cache
-         qx7vtkd.example.net                         A      no such name  N/A                    reply to a program
-         zp8ynal.example.net                         A      no such name  N/A                    reply to a program
```

This is shortened. The real table has 16 rows and more columns: the process, the lifetime of the answer, when it runs out, the DNS server that sent it, and the address in memory. You can read the story from it. The machine found a server, got an order as text, sent out two pieces of data (`75736572732e637376` is hex for `users.csv`) and tried names that look random.

The journal and `/var/log` of this machine had no line with any of the `example.net` names.

| The same image | Names that were asked for | Names that only stood in a file |
|---|---|---|
| systemd's own list, on the running machine | 8 of 15 | 0 of 5 |
| `linux.sddns` | 8 of 15 | 0 of 5 |
| `linux.sddns --carve` | 12 of 15 | 0 of 5 |
| searching the image for text | 15 of 15 | 5 of 5 |

The text search finds more, but it can't tell you which names were asked for, when, or what the answer was. It was also easy for it here, because the DNS server of the test runs on the same machine.

Three names are missing. One had a lifetime of 15 seconds and was gone when I saved the memory. The other two got the answer "no such name", and [Ubuntu doesn't keep those](https://bugs.launchpad.net/ubuntu/+source/systemd/+bug/1895418). The script tried six such names, and `--carve` found four of them in old replies. The last two were already written over.

## How to use it

You need Volatility 3 (I tested with 2.29) and the symbols of the kernel, the same as for every Linux plugin. You don't need debug files for systemd.

```
git clone https://github.com/cyberhooman/vol3-sddns
vol -p vol3-sddns/plugins -f memory.img linux.sddns
```

| Option | What it does |
|---|---|
| `--carve` | also looks for old replies in the memory of the service, which can be from before the cache was emptied |
| `--pid` | only this process, when there is more than one |

It takes 6 to 10 seconds for an image of 1 GB. It also works with `timeliner`. Use the body file (`--create-bodyfile`) for the times. The table that Volatility 2.29 prints on the screen moves the times of every plugin by one row.

| Source | Meaning |
|---|---|
| cache | systemd would still answer with this record, or it has just run out |
| side record | the same, for a record that came along with the answer to another question |
| maybe old | the record is whole, but the cache does not list it any more |
| reply packet | only with `--carve`: a reply from the DNS server that is still in memory |
| reply to a program | only with `--carve`: what the service told a program. It has no time and no server |

## How it works

The plugin takes the memory of the process `systemd-resolved` and looks for the records of its cache. systemd keeps them in a queue, sorted by the time they run out. Only a record that such a queue points to is shown as "cache". That matters, because removed records can stay in memory and look fine.

The fields are not in the same place in every version of systemd. I compared the source of versions 235 to 262 and wrote down the six different layouts. The version comes from the name of a library that the process uses, like `libsystemd-shared-255.so`. With a newer version the plugin tells you that it doesn't know it, and a record is only shown when its parts agree with each other.

systemd saves when a record runs out, not when it came. The plugin works that out from the shortest lifetime in the whole reply. From version 248 it can also read the time from the reply.

If a part of the memory is not in the image, the plugin warns you and says how many records are missing at least.

## What I measured

A DNS server inside each test machine answered 45 questions of different kinds and 600 more names, and wrote every answer in a log. I saved four images of each system: after the questions, after the cache was emptied, after the service was restarted, and with a second service in a network of its own. Then I compared every row with that log: name, type, answer, lifetime, server and time.

| System | systemd | Records in the cache, as systemd lists them | Shown by the plugin | Names left after the cache was emptied, with `--carve` |
|---|---|---|---|---|
| Debian 11 | 247 | 711 | 711 | 602 of 641 |
| Debian 12 | 252 | 712 | 712 | 65 of 641 |
| Debian 13 | 257 | 750 | 750 | 10 of 645 |
| Ubuntu 24.04 | 255 | 714 | 714 | 429 of 642 |
| Fedora 45 | 262 | 714 | 714 | 9 of 641 |

The 20 images gave 4,798 rows with `--carve`, and none of them was wrong. 40 of these rows are names that Debian 13 announces about itself in the local network. My server can't have those in its log, so I compared them with systemd's own list.

The last column depends a lot on the version and on what happens next. I saved the memory a few seconds after emptying the cache, so take it as the best case. Most of these names come without a time.

For these images I switched the service on where it was off, and I set the cache to keep everything. The sample is different, that one has Ubuntu's normal settings.

I also took 2 to 60 percent of the memory pages away. The plugin then showed less, and nothing that was wrong.

## What it can not do

- It only helps when the machine uses systemd-resolved. Ubuntu and [Fedora](https://fedoraproject.org/wiki/Changes/systemd-resolved) do that by default, [Debian does not](https://www.debian.org/releases/bookworm/amd64/release-notes/ch-information.en.html).
- A program that asks a DNS server directly, or over HTTPS, goes around the service. Then there is nothing to find.
- It looks back two hours at most, and most answers live for minutes. So save the memory early.
- It doesn't say which program asked. systemd doesn't keep that.
- Ubuntu doesn't keep "no such name", so names that failed are only there with `--carve`, and not all of them.
- On systemd before 248 there is no time for "no such name".
- I tested it on machines with systemd 247 to 262. Versions 235 to 246 are in the plugin too, but only the unit tests cover them, with memory that I made up.
- CAA records are listed, but their content is not taken apart.
- It is for 64 bit Intel and AMD machines, not for ARM.

## What was there before

For Windows there was [dnscache](https://github.com/mnemonic-no/dnscache) by mnemonic, a Volatility 2 plugin that reads the cache of the Windows DNS service. For Linux I searched GitHub, the plugins that come with Volatility 3 and the web, and found none. If you know one, please tell me and I will name it here.

## Check it yourself

1. `python -X utf8 tests/test_sddns.py` runs 45 tests in two seconds. No image needed, only Volatility 3. With `--mutants` it puts 82 mistakes in the plugin, one at a time, and checks that the tests notice each of them. That takes about a minute.
2. The memory sample is in this repository, 57 MB packed and 1 GB unpacked. Unpack it with `xz -dk sample/memory.raw.xz` (7-Zip can do it too).
3. Run the plugin and compare it with the log of the DNS server:

```
vol -q -s sample/symbols -p plugins -f sample/memory.raw -r csv linux.sddns --carve > report.csv
python -X utf8 lab/check_dns_sample.py report.csv sample/answers.json
```

It says 12 of 15 names, 0 of 5 names that nobody asked for, and 0 rows that are not in the log.

4. The output for all 20 images is in `results/`, with the server's log and systemd's own list. `python -X utf8 lab/score_dns2.py` compares them again.

To build the images yourself, see [lab/README.md](lab/README.md).

## License

The same as Volatility 3, the [Volatility Software License 1.0](LICENSE.txt). The plugin is donated under the Volatility Foundation, Inc. Individual Contributor Licensing Agreement.
