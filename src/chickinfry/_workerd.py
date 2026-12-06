"""Compatibility import for existing generated servers."""

import sys
from typing import TYPE_CHECKING

from . import _host

if TYPE_CHECKING:
    from ._host import (
        Realtime as Realtime,
    )
    from ._host import (
        Storage as Storage,
    )
    from ._host import (
        _authenticate as _authenticate,
    )
    from ._host import (
        _bind_log as _bind_log,
    )
    from ._host import (
        _fetch as _fetch,
    )
    from ._host import (
        _HostPort as _HostPort,
    )
    from ._host import (
        _HostRequest as _HostRequest,
    )
    from ._host import (
        _JSBridge as _JSBridge,
    )
    from ._host import (
        _LogStream as _LogStream,
    )
    from ._host import (
        _realtime_authorize_path as _realtime_authorize_path,
    )
    from ._host import (
        _realtime_request as _realtime_request,
    )
    from ._host import (
        _request as _request,
    )
    from ._host import (
        _trusted_session as _trusted_session,
    )
    from ._host import (
        _wait_until as _wait_until,
    )

# Both import paths must share the request and transaction state.
sys.modules[__name__] = _host
