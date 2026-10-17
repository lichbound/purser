"""Conservative scheduling estimates, not a promise about provider execution time."""

HTTP_SECONDS = 90
EFFECT_REPLY_SECONDS = 180
REPLY_SECONDS = 1200
RETRY_SECONDS = (5, 15, 30)
IO_MARGIN = 30
APPROVAL_SECONDS = 300
RUN_CAP = 3600
MAX_MODEL_CALLS = 8


def check_waits(http=HTTP_SECONDS, effect=EFFECT_REPLY_SECONDS, worker=REPLY_SECONDS):
    if not 0 < http < effect < worker:
        raise ValueError("wait order must be HTTP_SECONDS < EFFECT_REPLY_SECONDS < REPLY_SECONDS")
    if worker <= MAX_MODEL_CALLS * (http + max(RETRY_SECONDS)) + IO_MARGIN:
        raise ValueError("REPLY_SECONDS must cover a complete analyst assignment")


def step_seconds(role, calls=0):
    if role.startswith("analyst") and calls:
        return calls * (HTTP_SECONDS + max(RETRY_SECONDS)) + IO_MARGIN
    return IO_MARGIN + (HTTP_SECONDS if role == "sender" else 0)


def run_seconds(calls=0):
    if type(calls) is not int or not 0 <= calls <= MAX_MODEL_CALLS:
        raise ValueError(f"model calls must be between 1 and {MAX_MODEL_CALLS}")
    seconds = (2 * step_seconds("analyst_a", calls) + step_seconds("assembler")
               + step_seconds("sender") + APPROVAL_SECONDS + IO_MARGIN)
    if seconds > RUN_CAP:
        raise ValueError(f"run may need {seconds} s; configured cap is {RUN_CAP} s")
    return seconds


check_waits()
