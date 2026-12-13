import json, re, statistics, sys, pathlib

root = pathlib.Path(sys.argv[1])
runs = sorted(p for p in root.iterdir() if p.is_dir())
names = ["baseline-veth", "raw", "zudp", "zudp-secure", "zudp-reliable",
         "zudp-secure-reliable", "boringtun", "wireguard-go"]

def gbps(f):
    try:
        d = json.loads(f.read_text())
        return d["end"]["sum_received"]["bits_per_second"] / 1e9, d["end"]["sum_sent"].get("retransmits", 0)
    except Exception:
        return None, None

def ping(f):
    try:
        m = re.search(r"= ([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+) ms", f.read_text())
        loss = re.search(r"([\d.]+)% packet loss", f.read_text()).group(1)
        return float(m.group(2)), float(m.group(3)), float(loss)
    except Exception:
        return None, None, None

def med(xs):
    xs = [x for x in xs if x is not None]
    return statistics.median(xs) if xs else float("nan")

print(f"{'impl':22} {'idle avg ms':>11} {'load avg ms':>11} {'load max ms':>11} {'loss%':>6} {'TCP1 Gb/s':>9} {'retx1':>7} {'TCP4 Gb/s':>9}")
for n in names:
    idle = [ping(r / f"{n}.ping_idle") for r in runs]
    load = [ping(r / f"{n}.ping_load") for r in runs]
    t1 = [gbps(r / f"{n}.tcp.json") for r in runs]
    t4 = [gbps(r / f"{n}.tcp4.json") for r in runs]
    print(f"{n:22} {med([i[0] for i in idle]):11.3f} {med([l[0] for l in load]):11.3f} "
          f"{med([l[1] for l in load]):11.3f} {med([l[2] for l in load]):6.1f} "
          f"{med([t[0] for t in t1]):9.2f} {med([t[1] for t in t1]):7.0f} {med([t[0] for t in t4]):9.2f}")
