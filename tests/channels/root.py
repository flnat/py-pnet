"""Where the tests that need root may run: never on a computer that is in use."""

from collections.abc import Collection, Mapping


def refusal(
    system: str, user: int, interfaces: Collection[str], environment: Mapping[str, str]
) -> str | None:
    """Why the tests that need root must not run here, or None if they may.

    On Linux they need a network of their own, which has nothing but loopback at
    the start. macOS has no such networks, so there they only run on GitHub's
    machines, which are thrown away afterwards.
    """
    if system == "linux":
        others = sorted(set(interfaces) - {"lo"})
        if others:
            return (
                f"found the network interface {others[0]}: "
                "start them with `unshare --net`, as in ci.yml"
            )
    elif environment.get("GITHUB_ACTIONS") != "true":
        return f"on {system} they only run on GitHub's machines"
    if user != 0:
        return "they need root"
    return None
