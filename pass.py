import bcrypt

def hash_password(password: str) -> bytes:
    """
    Hashes a password using bcrypt with a generated salt.
    """
    # Generate a salt and hash the password
    salt = bcrypt.gensalt()
    hashed = bcrypt.hashpw(password.encode('utf-8'), salt)
    return hashed

def verify_password(stored_hash: bytes, provided_password: str) -> bool:
    """
    Verifies a provided password against a stored bcrypt hash.
    """
    try:
        # Check the provided password against the hash
        return bcrypt.checkpw(provided_password.encode('utf-8'), stored_hash)
    except ValueError:
        # Handle cases where the hash is invalid
        return False

# --- Example Usage ---
if __name__ == "__main__":
    original_password = "my_secure_password_123"
    
    # 1. Hashing the password during user registration
    password_hash = hash_password(original_password)
    print(f"Stored Hash: {password_hash}")

    # 2. Verifying during login
    user_attempt = "my_secure_password_123"
    if verify_password(password_hash, user_attempt):
        print("Access Granted: Passwords match.")
    else:
        print("Access Denied: Incorrect password.")
