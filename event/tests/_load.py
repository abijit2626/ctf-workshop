"""Load the event services by file path (launcher/spawner both call their module `app`)."""
import importlib.util
import pathlib
import sys
import types

EVENT_DIR = pathlib.Path(__file__).resolve().parents[1]


def load(name, relpath):
    spec = importlib.util.spec_from_file_location(name, EVENT_DIR / relpath)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def load_spawner():
    # The real docker SDK is only needed inside the spawner container; tests inject fakes.
    sys.modules.setdefault("docker", types.ModuleType("docker"))
    return load("ctf_shell_spawner", "shell/spawner/app.py")


def load_launcher():
    return load("ctf_shell_launcher", "shell/launcher/app.py")


def load_importer():
    return load("ctf_import_ctfd", "ctfd-import/import_ctfd.py")
