#!/bin/bash
#
# set -x
#
# tar -xzvf dist.tar
#
#
#!/bin/bash

gpg --import archivist.asc

flag=""

for n in {1..3}
do
  gpg --verify message.txt.sig message.txt > /dev/null 2>&1
  if [ $? -eq 0 ]; then
    gpg --verify "attachments/part$n.txt.sig" "attachments/part$n.txt"
    if [ $? -eq 0 ]; then
      FLAG_PARTn=$(cat "attachments/part$n.txt" | grep "FLAG_PART$n")
      flag=${flag}${FLAG_PARTn##*=}
    fi
  fi
done

echo $flag
