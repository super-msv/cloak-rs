from typing import Any, Callable, Optional, Union

__version__: str

class CloakError(Exception): ...
class ConfigError(CloakError): ...
class VpnError(CloakError): ...
class DestinationError(CloakError): ...
class NameNotFound(DestinationError): ...
class ConnectionRefused(DestinationError): ...
class DestinationTimeout(DestinationError): ...
class Timeout(CloakError): ...
class RequestError(CloakError): ...

class Response:
    status: int
    reason: str
    url: str
    headers: list[tuple[str, str]]
    @property
    def content(self) -> bytes: ...

class Proxy:
    @property
    def url(self) -> str: ...
    @property
    def closed(self) -> bool: ...
    def close(self) -> None: ...

class Pool:
    def __init__(
        self,
        args: list[str],
        reuse_connections: bool = False,
        user_agent: Optional[str] = None,
        cookies: bool = False,
        impersonate: Optional[str] = None,
    ) -> None: ...
    @property
    def impersonate(self) -> str: ...
    def request(
        self,
        method: str,
        url: str,
        headers: list[tuple[str, str]],
        body: Optional[bytes],
        timeout: Optional[float],
        follow_redirects: bool = True,
    ) -> Response: ...
    def endpoints(self) -> list[dict[str, Optional[str]]]: ...
    def proxy(self, port: int = 0) -> Proxy: ...

def load_env_files() -> list[str]: ...

class Chat:
    def send(self, data: bytes) -> None: ...
    def recv(self, timeout: Optional[float] = None) -> Optional[bytes]: ...
    def close(self) -> None: ...

def e2e_send(
    args: list[str],
    relay: Optional[str],
    direct: bool,
    path: Optional[str] = None,
    data: Optional[bytes] = None,
    name: Optional[str] = None,
    to: Optional[str] = None,
    on_code: Optional[Callable[[str], Any]] = None,
    stay: bool = False,
) -> bool: ...
def e2e_message(args: list[str], relay: Optional[str], direct: bool, name: str, text: str) -> None: ...
def e2e_seal(data: bytes, to: list[str] = ..., passphrase: Optional[str] = None) -> bytes: ...
def e2e_unseal(data: bytes, passphrase: Optional[str] = None) -> bytes: ...
def e2e_inbox(
    args: list[str],
    relay: Optional[str],
    direct: bool,
    from_: Optional[str] = None,
    folder: Optional[str] = None,
    as_bytes: bool = False,
    limit: int = ...,
) -> list[dict[str, Any]]: ...
def e2e_receive(
    args: list[str],
    relay: Optional[str],
    direct: bool,
    code: Optional[str] = None,
    from_: Optional[str] = None,
    output: Optional[str] = None,
    in_memory: bool = False,
    limit: int = ...,
) -> Union[bytes, str]: ...
def e2e_pair(
    args: list[str],
    relay: Optional[str],
    direct: bool,
    name: str,
    code: Optional[str] = None,
    on_code: Optional[Callable[[str], Any]] = None,
) -> str: ...
def e2e_contacts() -> list[tuple[str, str]]: ...
def e2e_forget(name: str) -> bool: ...
def e2e_chat(
    args: list[str],
    relay: Optional[str],
    direct: bool,
    code: Optional[str] = None,
    contact: Optional[str] = None,
    on_code: Optional[Callable[[str], Any]] = None,
) -> Chat: ...
def e2e_relay(listen: str) -> str: ...
