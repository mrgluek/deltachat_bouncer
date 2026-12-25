import sys
import database

def main():
    print("=== Deltachat Bouncer Admin Configuration ===")
    
    current_email = database.get_config("admin_dc_email")
    current_fp = database.get_admin_fingerprint()
    
    print(f"Current Admin Email: {current_email or 'Not set'}")
    print(f"Current Admin Fingerprint: {current_fp or 'Not set'}")
    print("\nLeave blank to keep current value, type 'clear' to remove.")
    
    new_email = input("New Admin Email: ").strip()
    new_fp = input("New Admin Fingerprint (e.g. 5A3B...): ").strip()

    email = current_email or ""
    if new_email:
        email = "" if new_email.lower() == 'clear' else new_email
    fp = current_fp or ""
    if new_fp:
        # clean up spaces/colons just in case
        fp = "" if new_fp.lower() == 'clear' else new_fp.upper().replace(" ", "").replace(":", "")

    # An address can be claimed by somebody else's key; only the fingerprint says who the admin is
    if email and not fp:
        print("\n❌ Not saved: an admin needs a key fingerprint too. In Delta Chat open your profile's "
              "encryption info, or clear both and send /initadmin to the bot.")
        sys.exit(1)

    if new_email:
        database.set_config("admin_dc_email", email)
    if new_fp:
        database.set_admin_fingerprint(fp)
    print("\n✅ Admin configuration updated successfully.")
    
if __name__ == "__main__":
    main()
