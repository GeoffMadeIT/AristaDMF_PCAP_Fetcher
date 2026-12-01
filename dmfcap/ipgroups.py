"""Named IP groups.

A group is a list of entries; each entry is one of
    10.1.1.5                 single address
    10.1.1.0/24              CIDR (host bits must be zero)
    10.1.1.10-10.1.1.40      inclusive range
    <other-group-name>       nested group reference
IPv4 and IPv6 both work. Resolving a list of references returns the minimal
set of CIDR networks covering them, which keeps recorder queries short.
"""

import ipaddress
import re

_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]*$")


class GroupError(ValueError):
    pass


def parse_address_entry(text):
    """Returns a list of ip_network objects if `text` is a literal address,
    CIDR or range; returns None if it does not look like an address at all
    (so the caller can treat it as a group name)."""
    text = str(text).strip()
    if "/" in text:
        try:
            return [ipaddress.ip_network(text, strict=True)]
        except ValueError as exc:
            if "host bits" in str(exc):
                raise GroupError(f"{text!r} has host bits set (did you mean "
                                 f"{ipaddress.ip_network(text, strict=False)}?)")
            return None
    if "-" in text:
        left, _, right = text.partition("-")
        try:
            a = ipaddress.ip_address(left.strip())
            b = ipaddress.ip_address(right.strip())
        except ValueError:
            return None
        if a.version != b.version:
            raise GroupError(f"range {text!r} mixes IPv4 and IPv6")
        if a > b:
            raise GroupError(f"range {text!r} is backwards")
        return list(ipaddress.summarize_address_range(a, b))
    try:
        return [ipaddress.ip_network(ipaddress.ip_address(text))]
    except ValueError:
        return None


class IPGroups:
    def __init__(self, definitions=None):
        self.defs = {}
        for name, entries in (definitions or {}).items():
            name = str(name)
            if parse_address_entry(name) is not None:
                raise GroupError(f"group name {name!r} looks like an IP address")
            if not _NAME_RE.match(name):
                raise GroupError(f"invalid group name {name!r}")
            if isinstance(entries, str):
                entries = [entries]
            if not isinstance(entries, (list, tuple)) or not entries:
                raise GroupError(f"group {name!r} must be a non-empty list of entries")
            self.defs[name] = [str(e).strip() for e in entries]
        # Validate everything up front so a typo fails at load, not mid-capture.
        for name in self.defs:
            self.resolve([name])

    def resolve(self, refs, _stack=()):
        """List of group names / literal entries -> sorted, collapsed list of
        ip_network objects (IPv4 first, then IPv6)."""
        if isinstance(refs, str):
            refs = [refs]
        nets = []
        for ref in refs:
            ref = str(ref).strip()
            literal = parse_address_entry(ref)
            if literal is not None:
                nets.extend(literal)
                continue
            if ref not in self.defs:
                known = ", ".join(sorted(self.defs)) or "none defined"
                raise GroupError(f"{ref!r} is neither an IP/CIDR/range nor a defined group (groups: {known})")
            if ref in _stack:
                raise GroupError("group cycle: " + " -> ".join(_stack + (ref,)))
            nets.extend(self.resolve(self.defs[ref], _stack + (ref,)))
        v4 = [n for n in nets if n.version == 4]
        v6 = [n for n in nets if n.version == 6]
        return (sorted(ipaddress.collapse_addresses(v4))
                + sorted(ipaddress.collapse_addresses(v6)))

    def describe(self):
        lines = []
        for name in sorted(self.defs):
            nets = self.resolve([name])
            total = sum(n.num_addresses for n in nets)
            lines.append(f"{name}: {len(nets)} network(s), {total} address(es)")
        return lines
