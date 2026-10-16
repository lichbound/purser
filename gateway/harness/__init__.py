"""Test infrastructure that talks to the broker only through the protocol.

Nothing in this package may import purser.broker, broker_server,
store, or filestore, so the same harness can test a broker rewritten in
another language.
"""
