"""Lab only: saves what linux.sddns reads of each systemd-resolved, so that it can be tried again without the image."""
import pickle, sys
from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.objects import utility
from volatility3.plugins.linux import pslist
from volatility3.plugins.linux.sddns import SdDns


class SaveDns(interfaces.plugins.PluginInterface):
    _required_framework_version = (2, 0, 0)

    @classmethod
    def get_requirements(cls):
        return [requirements.ModuleRequirement(name="kernel", description="k", architectures=["Intel64"]), requirements.StringRequirement(name="save", description="file")]

    def _generator(self):
        out = {}
        for task in pslist.PsList.list_tasks(self.context, self.config["kernel"]):
            if utility.array_to_string(task.comm) == "systemd-resolve" and task.mm:
                memory, version = SdDns.read_process(self.context, task)
                out[int(task.pid)] = (memory.parts, version, *SdDns.read_clock(self.context, self.config["kernel"], task))
                yield 0, (int(task.pid), version or 0, sum(len(p[1]) for p in memory.parts))
        pickle.dump(out, open(self.config["save"], "wb"))

    def run(self):
        return renderers.TreeGrid([("PID", int), ("Version", int), ("Bytes", int)], self._generator())
