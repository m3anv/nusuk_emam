from datetime import datetime, timedelta
from typing import Optional

from fastapi import FastAPI, HTTPException, Depends
from fastapi.security import OAuth2PasswordRequestForm
from jose import jwt
from passlib.hash import bcrypt

app = FastAPI()

JWT_SECRET = "CHANGE_ME_USE_ENV_OR_VAULT"
JWT_ALG = "HS256"
ACCESS_TOKEN_EXPIRES_MIN = 15

fake_users_db = {
    "pilgrim@example.com": {
        "email": "pilgrim@example.com",
        "hashed_password": bcrypt.hash("StrongP@ssw0rd"),
        "role": "pilgrim",
        "is_active": True,
    }
}

login_attempts = {}

def verify_password(plain, hashed):
    return bcrypt.verify(plain, hashed)

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None):
    to_encode = data.copy()
    expire = datetime.utcnow() + (expires_delta or timedelta(minutes=ACCESS_TOKEN_EXPIRES_MIN))
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, JWT_SECRET, algorithm=JWT_ALG)
    return encoded_jwt

@app.post("/auth/token")
def login(form_data: OAuth2PasswordRequestForm = Depends()):
    email = form_data.username.lower()
    now_min = datetime.utcnow().strftime("%Y%m%d%H%M")

    key = f"{email}:{now_min}"
    login_attempts[key] = login_attempts.get(key, 0) + 1
    if login_attempts[key] > 5:
        raise HTTPException(status_code=429, detail="Too many attempts. Try again later.")

    user = fake_users_db.get(email)
    if not user or not user["is_active"]:
        raise HTTPException(status_code=400, detail="Invalid credentials")

    if not verify_password(form_data.password, user["hashed_password"]):
        raise HTTPException(status_code=400, detail="Invalid credentials")

    access_token = create_access_token({"sub": email, "role": user["role"]})
    return {"access_token": access_token, "token_type": "bearer"}

