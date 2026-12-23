import threading

from paramiko.auth_handler import AuthHandler
from paramiko.common import (
    AUTH_FAILED,
    AUTH_SUCCESSFUL,
    cMSG_USERAUTH_INFO_RESPONSE,
    cMSG_USERAUTH_REQUEST,
)
from paramiko.message import Message
from paramiko.server import InteractiveQuery, ServerInterface


class _Server(ServerInterface):
    def __init__(self):
        self.calls = []

    def check_auth_none(self, username):
        self.calls.append(("none", username))
        return AUTH_SUCCESSFUL

    def check_auth_interactive(self, username, submethods):
        self.calls.append(("interactive", username))
        if username == "commie":
            return InteractiveQuery("otp", "", ("OTP", False))
        return AUTH_FAILED

    def check_auth_interactive_response(self, responses):
        self.calls.append(("info_response", responses))
        return AUTH_SUCCESSFUL if responses == ["123456"] else AUTH_FAILED

    def get_allowed_auths(self, username):
        return "password,keyboard-interactive"


class _Transport:
    server_mode = True
    session_id = b"test"
    auth_timeout = None

    def __init__(self):
        self.lock = threading.Lock()
        self.server_object = _Server()
        self.sent = []

    def _log(self, *args):
        pass

    def _send_message(self, m):
        self.sent.append(m.asbytes())

    def _auth_trigger(self):
        pass

    def close(self):
        pass


def _handler():
    transport = _Transport()
    return transport, AuthHandler(transport)


def _info_response(responses):
    m = Message()
    m.add_byte(cMSG_USERAUTH_INFO_RESPONSE)
    m.add_int(len(responses))
    for r in responses:
        m.add_string(r)
    m.rewind()
    m.get_byte()
    return m


def _auth_request(username, method):
    m = Message()
    m.add_byte(cMSG_USERAUTH_REQUEST)
    m.add_string(username)
    m.add_string("ssh-connection")
    m.add_string(method)
    m.rewind()
    m.get_byte()
    return m


def test_unsolicited_interactive_response_rejected():
    transport, handler = _handler()
    handler._parse_userauth_info_response(_info_response(["123456"]))
    assert not handler.authenticated
    assert handler.auth_fail_count == 1
    assert transport.server_object.calls == []


def test_solicited_interactive_response_still_works():
    transport, handler = _handler()
    handler._parse_userauth_request(
        _auth_request("commie", "keyboard-interactive")
    )
    handler._parse_userauth_info_response(_info_response(["123456"]))
    assert handler.authenticated
    # A second response without a new query is rejected / ignored post-auth
    handler2_transport, handler2 = _handler()
    handler2._parse_userauth_request(
        _auth_request("commie", "keyboard-interactive")
    )
    handler2._parse_userauth_info_response(_info_response(["000000"]))
    assert not handler2.authenticated
    handler2._parse_userauth_info_response(_info_response(["123456"]))
    assert not handler2.authenticated


def test_unknown_auth_method_does_not_fall_through_to_none():
    transport, handler = _handler()
    handler._parse_userauth_request(_auth_request("victim", "bogus-method"))
    assert not handler.authenticated
    assert transport.server_object.calls == []
