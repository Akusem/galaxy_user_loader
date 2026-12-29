# Galaxy user loader

Create [Galaxy](https://galaxyproject.org) accounts in bulk from a list of emails.

Useful for a course or a workshop: instead of creating each account by hand,
give the script a file of emails. It creates the accounts, generates a random
password for each one, and emails everyone their login information. Once the
course is over, it can purge the accounts and their data.

![Creating users from a file of emails](docs/add_users.gif)

## Install

Needs Python 3.11 or newer, and an admin account on the Galaxy server.

```bash
git clone https://github.com/Akusem/galaxy_user_loader
cd galaxy_user_loader
pip install -r requirements.txt
```

Then fill in the settings at the top of `galaxy_user_loader.py`:

| Setting | Value |
|---|---|
| `GALAXY_URL` | Address of your Galaxy server |
| `API_KEY` | API key of an admin (in Galaxy: user preferences > Manage API Key) |
| `SMTP_HOST`, `SMTP_PORT` | Email server used to send the login information |
| `MAIL`, `MAIL_PASSWORD` | Email account that sends it |

Do not commit these values.

## Usage

Write the emails in a text file, one per line, without empty lines:

```
alice@example.org
bob.martin@example.org
```

Run the script and choose an action:

```bash
python galaxy_user_loader.py
```

- **Add new Galaxy users**: creates the accounts and emails the login
  information. Emails that already have an account are skipped. The username is
  the part of the email before the `@`.
- **Purge Galaxy users**: permanently deletes the accounts in the file, and all
  their data.
- **Resend Users info from password file**: sends the emails again, for example
  if the email server was down.

When adding users, the script offers to save the passwords in a
`galaxy_user_<date>.txt` file, which *Resend* needs. The passwords are in plain
text, so delete the file when you no longer need it.

Tested with Galaxy 26.1.
