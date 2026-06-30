from pydantic import BaseModel, EmailStr, Field


class RegisterRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=100)
    email: EmailStr
    password: str = Field(..., min_length=8, max_length=128)


class LoginRequest(BaseModel):
    email: EmailStr
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


class UserResponse(BaseModel):
    id: str
    name: str
    email: str
    role: str
    created_at: str

    class Config:
        from_attributes = True


class ProfileResponse(BaseModel):
    id: str
    name: str
    email: str
    role: str
    created_at: str
    total_scans: int = 0

    class Config:
        from_attributes = True
