"""Starts a copy of the machine that make_ready.py saved."""
import os, shutil
HERE = os.path.dirname(os.path.abspath(__file__))
import vm
FIRST = vm.RUN
RUN = vm.RUN = os.path.join(HERE, "run", "d" + vm.DEBIAN)
os.makedirs(RUN, exist_ok=True)


def machine(name="scene"):
    disk = os.path.join(RUN, name + ".qcow2")
    if os.path.exists(disk): os.remove(disk)
    shutil.copyfile(os.path.join(FIRST, "lab.qcow2"), disk)
    vm.RUN = FIRST; boot = vm.direct_boot(); vm.RUN = RUN
    m = vm.Machine(name, port=vm.PORT + 500, extra=boot + ["-loadvm", "ready"], disk=disk)
    m.run("bind 'set enable-bracketed-paste off'")
    return m
