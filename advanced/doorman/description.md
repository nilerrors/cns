Doorman

The flag is served at /flag on this host, but the firewall blocks it: a direct request to /flag is refused (HTTP 403, "DROP"). The firewall uses port knocking: it opens /flag for your address only after it sees you "knock" on a specific sequence of ports, in the right order, within a time limit. Here the knock is an HTTP request to /knock/<port>. The firewall and knockd configuration is given below; read it to work out the sequence and the timing.

Base URL: http://cns-test.idlab.uantwerpen.be

Your task

    Read the configuration and find the knock sequence and its timing rules.
    Knock by sending GET /knock/<port> for each port, in order.
    Once the sequence is complete, GET /flag within the open window to read the flag.

/etc/iptables/rules.v4 (excerpt)

*filter
:INPUT DROP [0:0]
-A INPUT -i lo -j ACCEPT
-A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT
# ports 9001-9003 are used only for knocking (handled by knockd)
-A INPUT -p tcp --dport 9001 -j ACCEPT
-A INPUT -p tcp --dport 9002 -j ACCEPT
-A INPUT -p tcp --dport 9003 -j ACCEPT
# the flag service is opened dynamically by knockd, see below
COMMIT

/etc/knockd.conf

[openflag]
    sequence      = 9001,9002,9003
    seq_timeout   = 10
    tcpflags      = syn
    start_command = iptables -I INPUT -s %IP% -j ACCEPT   (opens /flag)
    cmd_timeout   = 10
    stop_command  = iptables -D INPUT -s %IP% -j ACCEPT

How to knock and read

A knock is one HTTP request. With curl, in order, then read the flag:

curl -s http://cns-test.idlab.uantwerpen.be/knock/9001
curl -s http://cns-test.idlab.uantwerpen.be/knock/9002
curl -s http://cns-test.idlab.uantwerpen.be/knock/9003
curl -s http://cns-test.idlab.uantwerpen.be/flag

Timing matters: the knocks must be in order and all within seq_timeout seconds, and /flag stays open only cmd_timeout seconds after a correct knock, so request /flag immediately after knocking.

Flag format: cns{...}.
