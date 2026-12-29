import os


def read(name):
    with open("/srv/" + name) as handle:  # VULN:CWE-22
        return handle.read()


def count(owner):
    os.system("du -s /srv/%d" % owner)
