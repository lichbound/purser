"""Advertised gateway bounds plus explicit client queueing and transport margins."""

from dataclasses import dataclass, field
import math

HTTP_SECONDS = 90  # Model lab configuration, per phase; not an effect bound.
LAB_EFFECT_SECONDS = {"http.send": 2 * HTTP_SECONDS, "mail.send": 1, "dispatch.send": 1}
LEGACY_EFFECT_SECONDS = {**LAB_EFFECT_SECONDS, "mail.send": 60}
QUEUE_MARGIN = 30
NETWORK_MARGIN = 15
COORDINATOR_MARGIN = 30
RETRY_SECONDS = (5, 15, 30)
IO_MARGIN = 30
APPROVAL_SECONDS = 300
RUN_CAP = 3600
MAX_MODEL_CALLS = 8


def validate_bounds(bounds):
    if (not isinstance(bounds, dict) or not {"http.send", "mail.send"} <= bounds.keys()
            or any(not isinstance(op, str) or type(seconds) not in (int, float)
                   or not math.isfinite(seconds) or seconds <= 0 for op, seconds in bounds.items())):
        raise ValueError("effect_seconds must contain positive finite HTTP and mail bounds")
    return dict(bounds)


def check_waits(bound, effect, worker, calls=MAX_MODEL_CALLS):
    if not 0 < bound + QUEUE_MARGIN < effect < worker:
        raise ValueError("wait order must include QUEUE_MARGIN below the effect and coordinator waits")
    if worker <= calls * (effect + max(RETRY_SECONDS)) + IO_MARGIN:
        raise ValueError("coordinator wait must cover a complete analyst assignment")


@dataclass(frozen=True)
class Timing:
    bounds: dict = field(default_factory=lambda: dict(LAB_EFFECT_SECONDS))
    source: str = "configured lab fallback (effect_seconds not advertised)"

    def __post_init__(self):
        object.__setattr__(self, "bounds", validate_bounds(self.bounds))
        check_waits(self.bounds["http.send"], self.effect_wait("http.send"), self.worker_wait(MAX_MODEL_CALLS))

    @classmethod
    def hello(cls, reply, advertised, configured=None):
        if advertised:
            return cls(reply.get("effect_seconds"), "Purser authenticated hello")
        if configured is not None:
            return cls(configured)
        return cls(LEGACY_EFFECT_SECONDS, "legacy lab defaults (effect_seconds and lab configuration unavailable)")

    def effect_wait(self, op):
        return self.bounds[op] + QUEUE_MARGIN + NETWORK_MARGIN

    def worker_wait(self, calls=0):
        return max(self.step_seconds("analyst_a", calls), self.step_seconds("sender")) + COORDINATOR_MARGIN

    def step_seconds(self, role, calls=0):
        if role.startswith("analyst") and calls:
            return calls * (self.effect_wait("http.send") + max(RETRY_SECONDS)) + IO_MARGIN
        return IO_MARGIN + (self.effect_wait("mail.send") if role == "sender" else 0)

    def run_seconds(self, calls=0):
        if type(calls) is not int or not 0 <= calls <= MAX_MODEL_CALLS:
            raise ValueError(f"model calls must be between 1 and {MAX_MODEL_CALLS}")
        seconds = (2 * self.step_seconds("analyst_a", calls) + self.step_seconds("assembler")
                   + self.step_seconds("sender") + APPROVAL_SECONDS + IO_MARGIN)
        if seconds > RUN_CAP:
            raise ValueError(f"run may need {seconds:g} s; configured cap is {RUN_CAP} s "
                             f"(HTTP effect bound {self.bounds['http.send']:g} s)")
        return seconds

    def describe(self):
        return {"effect_seconds": self.bounds, "source": self.source,
                "queue_margin": QUEUE_MARGIN, "network_margin": NETWORK_MARGIN,
                "coordinator_margin": COORDINATOR_MARGIN}


def step_seconds(role, calls=0):
    return Timing().step_seconds(role, calls)


def run_seconds(calls=0):
    return Timing().run_seconds(calls)


REPLY_SECONDS = Timing().worker_wait(MAX_MODEL_CALLS)
