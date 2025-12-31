module app;

import std.stdio;
import std.exception;

import ui;
import vault;
import record;
import sodium;

void main()
{
    enforce(sodium_init() >= 0, "libsodium init failed");

    Vault current;
    bool signedIn = false;

    while (true)
    {
        writeln("\n1. Create vault");
        writeln("2. Sign in");
        writeln("3. Add password");
        writeln("4. Fetch password");
        writeln("q. Quit");

        auto choice = prompt("> ");

        try
        {
            switch (choice)
            {
                case "1":
                {
                    auto name = prompt("Vault name: ");
                    auto pw1 = readPassword("Master password: ");
                    auto pw2 = readPassword("Confirm password: ");
                    enforce(pw1 == pw2, "Passwords do not match");

                    current = createVault(name, pw1);
                    signedIn = true;
                    writeln("Vault created and signed in.");
                    break;
                }

                case "2":
                {
                    auto name = prompt("Vault name: ");
                    auto pw = readPassword("Master password: ");
                    current = openVault(name, pw);
                    signedIn = true;
                    writeln("Signed in successfully.");
                    break;
                }

                case "3":
                {
                    enforce(signedIn, "Not signed in");

                    auto record = PasswordRecord(
                        prompt("Record name: "),
                        prompt("Username: "),
                        readPassword("Password: ")
                    );

                    current.records ~= record;

                    saveVault(current);

                    writeln("Record added and vault saved.");
                    break;
                }

                case "4":
                {
                    enforce(signedIn, "Not signed in");

                    auto name = prompt("Record name: ");
                    bool found = false;

                    foreach (r; current.records)
                    {
                        if (r.name == name)
                        {
                            writeln("Username: ", r.username);
                            writeln("Password: ", r.password);
                            found = true;
                        }
                    }

                    if (!found)
                        writeln("Record not found.");

                    break;
                }

                case "q":
                    return;

                default:
                    writeln("Invalid option.");
            }
        }
        catch (Exception e)
        {
            writeln("Error: ", e.msg);
        }
    }
}
