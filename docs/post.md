# The machine still knew which names it had asked for

This is the write-up for `linux.sddns`, my third entry for the 2026 Volatility Plugin Contest. It is a separate entry from cachediff and deleted.

## The problem

You have the memory of a hacked Linux machine and you want to know who it talked to. `linux.sockstat` shows the connections that are open right now. It doesn't show the server the malware asked an hour ago, and it only gives you an address, not a name.

Names say a lot. A name can be the server that gives the orders. Some malware makes up hundreds of names a day and tries them all. And some hides data in the name itself. [Symbiote](https://intezer.com/blog/new-linux-threat-symbiote/) sent stolen passwords out like that.

## The idea

On Ubuntu and Fedora almost every program asks the same service when it wants to know an address. That service is systemd-resolved. It keeps the answers for up to two hours, in memory only.

So one process has a list of what the whole machine asked for. The plugin reads that list out of the image: the name, the answer, when it came, and which server sent it.

## What was hard

There are no debug files for systemd on a normal machine, so nobody tells you where the fields are. I went through the source of versions 235 to 262 and wrote down every change of the structures. There are six layouts. In my first version one of them was missing and another one started at the wrong version.

Then removed records. When systemd empties its cache, the old records can stay in memory and look perfectly fine. On Fedora my plugin showed 59 of them as if they were still in use, and 9 of those were wrong. Now it only calls something "cache" when systemd's own queue points to it.

The time was another one. systemd writes down when a record runs out, not when it came. You have to know the shortest lifetime in the whole reply, and that can belong to a record that isn't even kept.

And I fooled myself once. In all my tests I had told the service to keep everything. For the sample I left Ubuntu the way it comes, and suddenly the names that don't exist were missing. My first thought was a bug in the plugin. But systemd's own list didn't have them either. Ubuntu [doesn't keep "no such name"](https://bugs.launchpad.net/ubuntu/+source/systemd/+bug/1895418). That is why there is `--carve`, which looks for the old replies, and why the sample says 12 of 15 and not 15 of 15.

## How I tested it

A DNS server inside the test machine answers and keeps a log. That log is the answer sheet, and systemd's own list of its cache is the second one. I did this on five systems, from Debian 11 with systemd 247 to Fedora 45 with systemd 262, with four images each.

systemd listed 3,601 records in these images. The plugin shows all 3,601. With `--carve` it gives 4,798 rows, and none of them was wrong.

I also checked that my check works. I put 96 small errors in the output of the plugin, like one wrong digit or a time that is 5 seconds off, and it noticed all 96. The unit tests notice 82 of 82 mistakes that I put in the plugin on purpose.

## What it can not do

It is a small tool for one place. Debian doesn't use this service unless somebody installs it. Malware that asks its own DNS server goes around it. The records live for minutes or hours, not days. And systemd doesn't know which program asked, so the plugin can't tell you either.

But when it is there, it is the only place on the machine where these answers are.

## Why I think it should win

- It gives you names, answers and times that are not on the disk and not in the logs.
- It works without debug files. I tested it on real machines with systemd 247 to 262.
- It says how sure it is. A record in use, an old reply and a record that may be old have different labels.
- You can check it in two minutes with the sample. The log of the DNS server is in the repository.

The full numbers and the limits are in the [README](../README.md).
