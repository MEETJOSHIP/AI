"""Admin helpers. Run from the repository root:

    python -m backend.manage make-admin you@company.com
"""
import sys

from backend import models
from backend.database import Base, SessionLocal, engine


def make_admin(email: str) -> int:
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        user = db.query(models.User).filter(models.User.email == email.strip().lower()).first()
        if not user:
            print(f"No user with email {email!r}. Register the account in the app first.")
            return 1
        user.role = models.Role.admin
        db.commit()
        print(f"{user.email} is now an admin.")
        return 0
    finally:
        db.close()


def main(argv: list[str]) -> int:
    if len(argv) == 2 and argv[0] == "make-admin":
        return make_admin(argv[1])
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
