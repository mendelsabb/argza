# argza lab scenario (see test/lab/vm/runner.py for the EXPECT syntax)
NAME=E-useradd-five-at-once
FAMILY=E
SETUP='for i in 1 2 3 4 5; do useradd -m -s /bin/bash gwlteam$i; done'
EXPECT='new USR-0003 subject=^gwlteam1$ within 15
new USR-0003 subject=^gwlteam2$ within 15
new USR-0003 subject=^gwlteam3$ within 15
new USR-0003 subject=^gwlteam4$ within 15
new USR-0003 subject=^gwlteam5$ within 15
max 5 *'
CLEANUP='for i in 1 2 3 4 5; do userdel -rf gwlteam$i 2>/dev/null; done'
EXPECT_OFF='none 15'
