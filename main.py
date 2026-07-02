# main.py

import jwt
from fastapi import FastAPI
from fastapi.responses import JSONResponse
from pydantic import BaseModel

app = FastAPI()

# 1. The public key given in the assignment
PUBLIC_KEY = """-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA2okOHspNjgA+2rTLbeuY
cxiP/hG8C6Sb9iwg3yiLAA4HCnpITcbWCSelbvbYGuc3EbNy4xFyf5Cbj5DHJMID
EkryOgyd2giIIIBOUBj8S63uGcnRpOBh9NFatfNwheKuzsPuVNldu6A9cNteNpXc
WyJjG2axVfmq7i6SuKr1JoWYG7xTTAvKPujSl4OtsQfO3h5NepzdfXpr28oNnzfW
ed+zclR6BcmNNo/WVfJ4xyCLSf0BCOgdTgW6PdaChd1l9VDetJZVEgC5tkyvXsfI
SI6iyrYbKR0NEBSqq4XkadEjsCs4F1RncsS4LlgniT7GlkL9Mce3b0wGLs9/7ZIX
dQIDAQAB
-----END PUBLIC KEY-----"""

# 2. The exact Issuer and Audience from the assignment
ISSUER = "https://idp.exam.local"
AUDIENCE = "tds-vwhcg81i.apps.exam.local"


# 3. Setup the expected JSON input
class TokenRequest(BaseModel):
    token: str


# 4. The actual bouncer endpoint
@app.post("/verify")
async def verify_token(request: TokenRequest):
    try:
        # PyJWT is amazing. By passing issuer and audience here,
        # it automatically checks the signature, the exp, the iss, and the aud!
        # If ANY of those fail, it throws an error and jumps to the "except" block below.
        decoded = jwt.decode(
            request.token,
            PUBLIC_KEY,
            algorithms=["RS256"],
            issuer=ISSUER,
            audience=AUDIENCE,
        )

        # If we get here, the token is 100% valid. Return the 200 OK success response.
        return {
            "valid": True,
            "email": decoded.get("email", ""),
            "sub": decoded.get("sub", ""),
            "aud": decoded.get("aud", ""),
        }

    except Exception:
        # If the token is expired, tampered, wrong audience, etc., reject it.
        # We return a 401 status code and exactly {"valid": false}
        return JSONResponse(status_code=401, content={"valid": False})


# A simple root endpoint just to check if the server is alive
@app.get("/")
async def root():
    return {"status": "ok"}
