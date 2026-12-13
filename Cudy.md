## Cudy TR3000 v1 uboot

[immortalwrt](https://firmware-selector.immortalwrt.org/)

[uboot刷写](https://www.dreambuildinglab.com/router/openwrt/cudy-tr3000-firmware-flash-openwrt-u-boot-layout-complete-tutorial-unlock-mtd-tftp-recovery-and-firmware-upgrade.html)

安装 kmod-mtd-rw 模块
```bash
apk update && apk add kmod-mtd-rw
````

插入 mtd-rw 模块
```bash
insmod mtd-rw i_want_a_brick=1
```

BL2（Bootloader 第二阶段）是负责初始化硬件的引导程序
```bash
mtd write immortalwrt-mediatek-filogic-cudy_tr3000-v1-ubootmod-preloader.bin BL2
```

FIP（包含 BL31 + U-Boot）是引导 Linux 内核的部分
```bash
mtd write immortalwrt--mediatek-filogic-cudy_tr3000-v1-ubootmod-bl31-uboot.fip FIP
```

tftp恢复文件

IP 地址: 192.168.1.254

子网掩码: 255.255.255.0

网关: 192.168.1.1（设备默认网关）

清除旧的安全指纹
```bash
ssh-keygen -R 192.168.1.1
```

ssh 登录
```bash
ssh root@192.168.1.1
```

scp 上传文件
```bash
scp -O 'D:\Download\sysupgrade.itb' root@192.168.1.1:/tmp/
```

执行 sysupgrade
```bash
sysupgrade -n sysupgrade.itb
```

强制允许不受信任的包
```bash
apk add --allow-untrusted /tmp/upload.apk
```

USB 上网需安装驱动，选择 DHCP 客户端，分配防火墙区域选择 wan
```bash
apk add kmod-usb-net kmod-usb-net-rndis kmod-usb-net-cdc-ether kmod-usb-net-cdc-ncm usbutils
```
