"""A stand-in for Windows Hello for the tests: two throw-away keys that sign nothing outside the tests, and nobody who has to type a PIN."""
import base64
import hashlib

from own_signature.hello import Answer, HelloError
from own_signature.windows import Windows

PRIMES = (
    (int(
        "ff56cb43852f37df92843bafcaba03ce579b4b0cc6d03f5ffc4ae1d138180313ccb82becbe2021bb9819146239f5ccfe19d81c825138e8a7f96562999368e659"
        "eea5e19b57fc790d98ea9602f73c2c08397f913353b91887460ae6847c821732a015c99dc25607008716330d015b82259873226c442c94b561f0d8ff304b0b0d", 16), int(
        "b6cdd5808a2c62983cc21754388c2d976ca55593d05092f1ed0f82ea0fcf989a76fb0a80d2cc54b1e2d5141a2b84e3b93d083b38333835e8de753595178e5ab2"
        "358fe03c87a6a5e0f2a8e1887d10c7d8b395a18f2c37c798e46a3e12f7f9c3751c15ae351fa717983501d8989d864739e75e25f68b4ee14b4ce3851ddae50d57", 16)),
    (int(
        "d3f0db1b6b91be93ac6e6335fdb9e85c2c5d8f9bf39fa153a60bcb34b5d8f6b2ac7ee1c1345e45e2c0893e666558faccb5138f08235da61195361eda15e52a82"
        "60a3285d5ca2e55cb5c053f38dc41e2a551b6e34512f2030623ced5a050cfacb1424b6c91697cc8c926550f5519667583eae58316ebf12ad1afe2e46282f6f99", 16), int(
        "bb1b49ab9be4d5509b6b9395a321072f2ab8ba35ca8cb86815a642728ca22a48829396edf4aae5d31e65e46a5b8abcf5f308df6fd382084eeb349cd4c1b06603"
        "b8623f0bbf2d4741ada0281a9e1d0303befe089df2a3414f6436ceedff42e77f1be93a96bf99a7ad8cb837d688500da3b5d5defac9b71ce24aab663d272dd893", 16)))
E = 65537


def _der(kind, data):
    size = bytes([len(data)]) if len(data) < 128 else (b"\x81" + bytes([len(data)]) if len(data) < 256 else b"\x82" + len(data).to_bytes(2, "big"))
    return bytes([kind]) + size + data


def _number(n):
    return _der(2, n.to_bytes(n.bit_length() // 8 + 1, "big"))


def public_of(n, e=E):
    pair = _der(0x30, _number(n) + _number(e))
    return base64.b64encode(_der(0x30, bytes.fromhex("300d06092a864886f70d0101010500") + _der(3, b"\0" + pair))).decode("ascii")


def public(which=0):
    p, q = PRIMES[which]
    return public_of(p * q)


def raw_sign(block: bytes, which=0) -> str:
    p, q = PRIMES[which]
    return base64.b64encode(pow(int.from_bytes(block, "big"), pow(E, -1, (p - 1) * (q - 1)), p * q).to_bytes(256, "big")).decode("ascii")


def block_of(data: bytes) -> bytes:
    tail = bytes.fromhex("3031300d060960864801650304020105000420") + hashlib.sha256(data).digest()
    return b"\0\1" + b"\xff" * (253 - len(tail)) + b"\0" + tail


def sign(data: bytes, which=0) -> str:
    return raw_sign(block_of(data), which)


class Log:
    """What Windows' own log does: lines can be added, and that is all a program can do. `no`: why Windows does not take or show anything."""

    def __init__(self):
        self.lines, self.no = [], None

    def add(self, text):
        if self.no:
            raise self.no
        self.lines.insert(0, text)

    def texts(self):
        if self.no:
            raise self.no
        return list(self.lines)


class Hand:
    """What Windows Hello does, without Windows. `held`: the keys it has, by name."""

    def __init__(self):
        self.held, self.asked, self.seconds, self.no, self.next = {}, [], 4.0, {}, 0

    def _step(self, what, name):
        self.asked.append(what)
        if what in self.no:
            raise self.no[what]
        if what != "create" and name not in self.held:
            raise HelloError("Windows does not have this key", "NotFound")

    def state(self, name):
        self._step("state", name)
        return Answer(public(self.held[name]))

    def create(self, name):
        self._step("create", name)
        self.held[name], self.next = self.next, 1
        return Answer(public(self.held[name]))

    def sign(self, name, data):
        self._step("sign", name)
        return Answer(public(self.held[name]), sign(data, self.held[name]), self.seconds)


def _of_the_hand(name):
    return property(lambda self: getattr(self.hello, name), lambda self, value: setattr(self.hello, name, value))


class StandIn(Windows):
    """All that the book asks of Windows, without Windows. `now`: the seconds on its clock."""
    held, asked, seconds, no, next = (_of_the_hand(name) for name in ("held", "asked", "seconds", "no", "next"))

    def __init__(self):
        self.now = 1000.0
        super().__init__(Hand(), Log(), lambda: self.now)

    def later(self, seconds=10 * 24 * 3600):
        """So much later that every answer is asked for again."""
        self.now += seconds

    def restart(self):
        """As after a restart of the program: it remembers nothing."""
        self._keys.clear()
        self._read = (None, [])
