"""Create the first Superadmin account, or reset an existing account to Superadmin.

Run from the project folder with the venv active:
    python create_superadmin.py
"""
import getpass

from app import create_user, db, generate_password_hash, get_user_by_username, validate_new_user


def main():
    print("Create a NetTrack Superadmin account\n")
    username = input("Username: ").strip().lower()
    password = getpass.getpass("Password (min 8 characters, hidden while you type): ")
    confirm = getpass.getpass("Type the password again: ")

    if password != confirm:
        print("\nThe passwords don't match. Nothing was saved.")
        return

    error = validate_new_user(username, password, "superadmin")
    if error:
        print(f"\n{error} Nothing was saved.")
        return

    if get_user_by_username(username):
        db(
            "UPDATE users SET password_hash = %s, role = 'superadmin' WHERE username = %s;",
            (generate_password_hash(password), username),
            fetch=None,
        )
        print(f"\n'{username}' already existed: it is now a Superadmin with the new password.")
    else:
        create_user(username, password, "superadmin")
        print(f"\nSuperadmin '{username}' created. Start the app and log in at /login.")


if __name__ == "__main__":
    main()
