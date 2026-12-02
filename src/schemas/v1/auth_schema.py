from pydantic import BaseModel
from typing import Optional




class LoginRequest(BaseModel):
    email: str
    password: str
    # v9.6.3 sign-in CAPTCHA (only looked at when the installation asks for one)
    captcha_token: str | None = None        # built-in picture: the token that came with it
    captcha_answer: str | None = None       # ... and the characters the user typed
    captcha_response: str | None = None     # Turnstile / hCaptcha / reCAPTCHA: the widget's response


class LoginResponse(BaseModel):
    access_token : str|None
    refresh_token : str|None
    two_fa_enabled : bool
    challenge_token:str|None



class CreateUserRequest(BaseModel):
    name: str
    email: str
    password: str
    role : str


class CreateUserResponse(BaseModel):
    name: str
    email: str
    role : str


class SignupRequest(BaseModel):
    name : str
    email : str
    password : str


class SignupResponse(BaseModel):
    access_token : str
    refresh_token : str



class UpdateUserRequest(BaseModel):
    email : str
    name : Optional[str] = None
    password : Optional[str] = None
    role : Optional[str] = None
    is_active : Optional[bool] = None


class UpdateUserResponse(BaseModel):
    email:str
    name: str
    role : str



class DeleteUserRequest(BaseModel):
    email: str



class RefreshAccessTokenRequest(BaseModel):
    refresh_token: str



class RefreshAccessTokenResponse(BaseModel):
    access_token : str


class ApplicationUser(BaseModel):
    id: int | None = None
    name: str | None = None
    email: str
    role : str
    two_fa_enabled: bool = False
    is_active: bool = True



class GetUsersResponse(BaseModel):
    users : list[ApplicationUser]



class TwoFASetupResponse(BaseModel):
    secret: str
    otpauth_uri: str
    qr_code_png_base64: str




class TwoFACodeRequest(BaseModel):
    code: str


class TwoFAEnableResponse(BaseModel):
    two_fa_enabled: bool


class TwoFAVerifyRequest(BaseModel):
    challenge_token: str
    code: str


class TwoFADisableRequest(BaseModel):
    password: str
    code: str
