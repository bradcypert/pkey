module record;

import std.json;
import std.algorithm;
import std.array;

struct PasswordRecord
{
    string name;
    string username;
    string password;
}


string serializeRecords(PasswordRecord[] records) {
    JSONValue root;
    root = records.map!(r => JSONValue([
        "name": JSONValue(r.name),
        "username": JSONValue(r.username),
        "password": JSONValue(r.password),
    ])).array;

    return root.toString();
}

PasswordRecord[] deserializeRecords(string data) {
    auto parsed = parseJSON(data);
    PasswordRecord[] records;
    foreach (item; parsed.array)
    {
        records ~= PasswordRecord(
            item["name"].str,
            item["username"].str,
            item["password"].str,
        );
    }

    return records;
}