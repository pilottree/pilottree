# Bench devices — an example extension module

A module is a directory with an `extension.toml` and a program. This one
adds a kind of node (`ext.bench.device`), finds the devices on a machine,
and does three things to one. It is written in Python against nothing but
the two lines of JSON a module exchanges with PilotTree; no line of
PilotTree was changed for it.

Try it without a server:

    pt ext test examples/extensions/bench --discover
    pt ext test examples/extensions/bench identify --attrs '{"device":"sensor-1"}'
    pt ext test examples/extensions/bench flash --attrs '{"device":"sensor-1"}' --params '{"version":"1.5.0"}'

Make a package of it and sign it:

    pt ext keygen publisher.key          # prints the public key
    pt ext pack examples/extensions/bench -o bench-0.1.0.tar.gz
    pt ext sign bench-0.1.0.tar.gz --key publisher.key

Then install the package (with its `.sig`) in the console under
Administration → Extension modules, name the public key in the
`[extensions] signers` of each machine that should run it, and switch it
on for those machines. See the installation guide.
