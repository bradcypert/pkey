module ui;

import std.stdio;
import std.string;
import core.sys.posix.termios;

string prompt(string msg)
{
    write(msg);
    return readln().strip();
}

string readPassword(string prompt)
{
    write(prompt);

    termios oldt, newt;
    tcgetattr(0, &oldt);
    newt = oldt;
    newt.c_lflag &= ~ECHO;
    tcsetattr(0, TCSANOW, &newt);

    auto pw = readln().strip();

    tcsetattr(0, TCSANOW, &oldt);
    writeln();
    return pw;
}
