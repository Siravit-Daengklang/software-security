"""Student task: authenticate tokens and authorize each object. Sandbox only."""

import jwt

def decode_identity(token: str, secret: str, audience: str) -> str:
    """..."""
    claims = jwt.decode(
        token,
        secret,
        algorithms=["HS256"],
        audience=audience,
        options={"require": ["sub", "exp", "aud"]},
    )
    sub = claims.get("sub")
    if not sub:
        raise jwt.InvalidTokenError("missing sub")
    return sub


def owns_order(user: str, order: dict) -> bool:
    """Return True only when the authenticated user owns this order."""
    return user == order.get("owner")