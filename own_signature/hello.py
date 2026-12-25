"""Windows Hello makes the key and signs with it. The private half stays in Windows; no program gets it, this one included.

Windows itself asks for your PIN, finger or face, in its own window. `state` never asks. `create` and `sign` do.
It goes through Windows PowerShell, because that can call this part of Windows without anything to install.
"""
from __future__ import annotations

import base64
import json
import os
import subprocess
import threading
from dataclasses import dataclass

from process_utils import run_hidden

WAIT = 120                                            # seconds you have for the PIN
ASK_WAIT = 20
TOLD = {"NotFound": "Windows does not have this key", "UserCanceled": "You closed the Windows window, so nothing was signed", "UserPrefersPassword": "You chose a password; a key needs the PIN, finger or face",
        "CredentialAlreadyExists": "There is a key with this name already", "SecurityDeviceLocked": "Windows has locked the PIN after too many tries. Restart the PC and try again",
        "NotSupported": "Windows Hello is not set up. Windows Settings, Accounts, Sign-in options, PIN"}

# No double quotes in it: it is handed over as one argument. The question comes in on stdin as JSON, so nothing of it is ever run as a command.
SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$q = [Console]::In.ReadToEnd() | ConvertFrom-Json
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$as = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]
function Wait-For($what, $type) { $t = $as.MakeGenericMethod($type).Invoke($null, @($what)); $t.Wait(-1) | Out-Null; $t.Result }
$M = [Windows.Security.Credentials.KeyCredentialManager, Windows.Security.Credentials, ContentType = WindowsRuntime]
$R = [Windows.Security.Credentials.KeyCredentialRetrievalResult, Windows.Security.Credentials, ContentType = WindowsRuntime]
$S = [Windows.Security.Credentials.KeyCredentialOperationResult, Windows.Security.Credentials, ContentType = WindowsRuntime]
$B = [Windows.Security.Cryptography.CryptographicBuffer, Windows.Security.Cryptography, ContentType = WindowsRuntime]
$X = [Windows.Security.Cryptography.Core.CryptographicPublicKeyBlobType, Windows.Security.Cryptography.Core, ContentType = WindowsRuntime]
$o = @{ status = ''; public = ''; signature = ''; ms = 0 }
if (-not (Wait-For ($M::IsSupportedAsync()) ([bool]))) { $o.status = 'NotSupported' }
else {
  if ($q.do -eq 'create') { $k = Wait-For ($M::RequestCreateAsync($q.name, [Windows.Security.Credentials.KeyCredentialCreationOption]::FailIfExists)) $R }
  else { $k = Wait-For ($M::OpenAsync($q.name)) $R }
  $o.status = [string]$k.Status
  if ($o.status -eq 'Success') {
    $o.public = $B::EncodeToBase64String($k.Credential.RetrievePublicKey($X::X509SubjectPublicKeyInfo))
    if ($q.do -eq 'sign') {
      $w = [Diagnostics.Stopwatch]::StartNew()
      $r = Wait-For ($k.Credential.RequestSignAsync($B::DecodeFromBase64String($q.data))) $S
      $o.ms = $w.ElapsedMilliseconds
      $o.status = [string]$r.Status
      if ($o.status -eq 'Success') { $o.signature = $B::EncodeToBase64String($r.Result) }
    }
  }
}
[Console]::Out.Write(($o | ConvertTo-Json -Compress))
"""


class HelloError(Exception):
    """Windows Hello gave no key or no signature; the text is for the owner. `status` is Windows' own word for it."""

    def __init__(self, text: str, status: str = ""):
        super().__init__(text)
        self.status = status


@dataclass(frozen=True)
class Answer:
    public: str = ""
    signature: str = ""
    seconds: float = 0.0                              # how long the signing took: a PIN takes seconds, no question at all takes a moment


def powershell(env=None) -> str:
    """Windows' own PowerShell by its full path, so that another program with this name is never started."""
    env = os.environ if env is None else env
    return os.path.join(env.get("SystemRoot") or r"C:\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe")


def to_front(stop: threading.Event, every: float = 0.2):
    """Windows opens its PIN window behind the others when a program without a window asks. This brings that one window forward, once."""
    import ctypes
    u = ctypes.windll.user32
    while not stop.wait(every):
        window = u.FindWindowW("Credential Dialog Xaml Host", None)
        if window:
            u.SetForegroundWindow(window)
            return


class Hello:
    def __init__(self, run=run_hidden, windows=None, front=to_front):
        self._run, self._front = run, front
        self._windows = os.name == "nt" if windows is None else windows

    def state(self, name: str) -> Answer:
        """The public half of the key with this name. Never asks for the PIN. HelloError with status NotFound when there is none."""
        return self._ask({"do": "open", "name": name}, ASK_WAIT)

    def create(self, name: str) -> Answer:
        return self._with_window({"do": "create", "name": name})

    def sign(self, name: str, data: bytes) -> Answer:
        answer = self._with_window({"do": "sign", "name": name, "data": base64.b64encode(data).decode("ascii")})
        if not answer.signature:
            raise HelloError("Windows gave no signature")
        return answer

    def _with_window(self, question: dict) -> Answer:
        stop = threading.Event()
        helper = threading.Thread(target=self._front, args=(stop,), daemon=True, name="hello-front")
        if self._windows:
            helper.start()
        try:
            return self._ask(question, WAIT)
        finally:
            stop.set()

    def _ask(self, question: dict, wait: int) -> Answer:
        if not self._windows:
            raise HelloError("Windows Hello is a part of Windows", "NotSupported")
        try:
            out = self._run([powershell(), "-NoProfile", "-NonInteractive", "-Command", SCRIPT], input=json.dumps(question), capture_output=True, text=True, timeout=wait)
            said = json.loads(out.stdout)
            status = str(said["status"])
            answer = Answer(str(said["public"] or ""), str(said["signature"] or ""), float(said["ms"]) / 1000)
        except subprocess.TimeoutExpired:
            raise HelloError("Windows Hello gave no answer in time. Look for its window behind the others and try again") from None
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise HelloError(f"Windows Hello could not be asked ({type(exc).__name__})") from exc
        if status != "Success":
            raise HelloError(TOLD.get(status, f"Windows Hello said no ({status or 'no reason given'})"), status)
        if not answer.public:
            raise HelloError("Windows gave no key")
        return answer
