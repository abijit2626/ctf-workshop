import unittest

import _load

spawner_mod = _load.load_spawner()


class FakeContainer:
    def __init__(self, name, uid, registry):
        self.name = name
        self.labels = {"ctf.role": "student-shell", "ctf.user_id": str(uid)}
        self.status = "running"
        self._registry = registry

    def remove(self, force=False):
        self._registry.remove(self)


class FakeContainers:
    def __init__(self):
        self.items = []
        self.run_kwargs = []

    def list(self, all=False, filters=None):
        wanted = (filters or {}).get("label", [])
        if isinstance(wanted, str):
            wanted = [wanted]
        out = []
        for c in self.items:
            have = {f"{k}={v}" for k, v in c.labels.items()}
            if (all or c.status == "running") and set(wanted) <= have:
                out.append(c)
        return out

    def run(self, **kwargs):
        self.run_kwargs.append(kwargs)
        uid = int(kwargs["labels"]["ctf.user_id"])
        self.items.append(FakeContainer(kwargs["name"], uid, self.items))


class FakeDocker:
    def __init__(self):
        self.containers = FakeContainers()


class SpawnerTests(unittest.TestCase):
    def make(self, grace=30.0):
        self.now = [100.0]
        self.docker = FakeDocker()
        return spawner_mod.ContainerSpawner(
            self.docker, sweep_grace_sec=grace, clock=lambda: self.now[0], max_containers=3
        )

    def test_container_policy_is_hardcoded(self):
        sp = self.make()
        sp.ensure(7, username="Alice Smith!!")
        kw = self.docker.containers.run_kwargs[0]
        self.assertEqual(kw["image"], "ctf-student-shell:latest")
        self.assertEqual(kw["cap_drop"], ["ALL"])
        self.assertTrue(kw["read_only"])
        self.assertEqual(kw["user"], "player")
        self.assertIn("no-new-privileges:true", kw["security_opt"])
        self.assertEqual(kw["pids_limit"], 64)
        self.assertNotIn("volumes", kw)
        self.assertTrue(kw["name"].startswith("ctf-shell-alice-smith-7-"))

    def test_sweep_spares_a_freshly_created_shell(self):
        sp = self.make(grace=30)
        name = sp.ensure(1, username="a")["name"]
        self.now[0] += 5  # launcher is still waiting for ttyd; its keep set is stale
        sp.sweep(set())
        self.assertEqual([c.name for c in self.docker.containers.items], [name])

    def test_sweep_removes_shell_once_grace_has_passed(self):
        sp = self.make(grace=30)
        sp.ensure(1, username="a")
        self.now[0] += 31
        sp.sweep(set())
        self.assertEqual(self.docker.containers.items, [])

    def test_sweep_still_honours_keep_names(self):
        sp = self.make(grace=30)
        name = sp.ensure(1, username="a")["name"]
        self.now[0] += 999
        sp.sweep({name})
        self.assertEqual([c.name for c in self.docker.containers.items], [name])

    def test_orphans_from_before_a_spawner_restart_are_swept_immediately(self):
        sp = self.make(grace=30)
        self.docker.containers.items.append(FakeContainer("ctf-shell-old-9-aaaaaa", 9, self.docker.containers.items))
        sp.sweep(set())
        self.assertEqual(self.docker.containers.items, [])

    def test_stop_removes_and_forgets_creation_time(self):
        sp = self.make()
        sp.ensure(1, username="a")
        sp.stop(1)
        self.assertEqual(self.docker.containers.items, [])
        self.assertEqual(sp._born, {})

    def test_creation_times_do_not_leak_for_containers_removed_elsewhere(self):
        sp = self.make()
        sp.ensure(1, username="a")
        self.docker.containers.items.clear()  # removed behind our back (e.g. `docker rm -f`)
        sp.sweep(set())
        self.assertEqual(sp._born, {})

    def test_capacity_limit(self):
        sp = self.make()
        for uid in (1, 2, 3):
            sp.ensure(uid, username=f"u{uid}")
        with self.assertRaises(spawner_mod.CapacityError):
            sp.ensure(4, username="u4")


if __name__ == "__main__":
    unittest.main()
