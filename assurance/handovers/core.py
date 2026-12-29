"""``mythos_core.handover``, loaded by the first request that needs it: ``from . import core as ho``.

The list of routes is loaded by whatever request a worker serves first, a stop included. It loads this
package's views and none of the core's definition of a handover, so one that would not load costs
these routes and nothing else (``tests/test_the_observed_effect_is_mythos_cores.py`` holds the like for the
definition that one rests on). No module here reads a name of it as it is imported."""


def __getattr__(name: str):
    if name.startswith("__"):
        raise AttributeError(name)
    from mythos_core import handover

    return getattr(handover, name)
