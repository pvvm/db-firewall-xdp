How to compile:

Give permission for script
chmod +x update_bpftool.sh

Script that updates the bpftool version
./update_bpftool.sh

Set permission:
sudo chmod +x /usr/sbin/bpftool

Fix error of asm/types.h link:
sudo ln -s /usr/include/x86_64-linux-gnu/asm /usr/include/asm

./configure
make

Note:
In NICs with ice driver, libxdp might complaint about the MTU size being too big.
We can set a limit of 1500 with:
sudo ip link set dev enp59s0f1np1 mtu 1500

Run XDP program:
Load:
sudo ./xdp_load_and_stats --dev interface-id

Unload:
sudo ./xdp_load_and_stats --dev interface-id --unload-all

Run TC program:
sudo ./tc_load --dev interface_id



Install MySQL server:
sudo apt install mysql-server -y
sudo systemctl start mysql
sudo systemctl enable mysql
sudo apt install libmysqlclient-dev -y


Using Employees DB:
https://github.com/datacharmer/test_db