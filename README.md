# Dell VEP4600 / Edge 3400 BMC fan patch

Offline patch tool and notes for Dell EMC VEP4600 and Dell Edge 3400 BMC firmware `2.30`
(AMI MegaRAC on AST2500).

Fork of [ndenev/vep4600-bmc](https://github.com/ndenev/vep4600-bmc). The script patches
Dell's `VEP4600-BMC-v2.30.ima`: it changes a few bytes in `libipmipdk.so.2.26.0` (fan count,
fan curve, CPU fan zone) and updates the checksums AMI YAFU checks. It does not flash anything.

## Legal and safety notes

This project is unofficial and is not affiliated with, endorsed by, or supported by Dell.

The repository includes original tooling and factual notes only. It does not include Dell
firmware images, extracted firmware files, Dell binaries, Dell source code, YAFU binaries, or
decompiled code.

Use this only on hardware that you own or are authorized to service. Firmware modification can
void support agreements, violate license terms, damage hardware, or leave a BMC unbootable.
Keep a tested recovery path: flash the standby image slot and keep a stock image in the other.

## How the stock fan control works

Findings from reading the 2.30 fan library; see the comments in the script for addresses.

- The fan PWM is the highest of: a floor (20 % on four-fan units, 30 % on five-fan units), an
  inlet "ladder" on BMC sensor `08h` (`Inlet3_Temp` on an Edge 3400), and a CPU zone on sensor
  `01h`.
- The CPU zone is a PID whose setpoint is TjMax−8, so in practice it never acts.
- The ladder ignores any reading that differs from the previous one by more than 3 °C. After a
  BMC reset the previous reading is 0, so the fans sit at the floor until the inlet rises by
  1–3 °C between two control cycles.
- The fan count (`gFanNum`) comes from one byte of the system EEPROM. On a four-fan unit the
  firmware does not drive, report or count a fifth fan even if one is fitted.
- Two failed or absent fans, counted over fans `1..gFanNum`, force 100 %. One does not.
- The fan count can be changed until the next BMC reset with an OEM IPMI command:
  `ipmitool raw 0x3a 0x10 0x00` reads it and `ipmitool raw 0x3a 0x10 0x01 0x05` sets it to 5.
  The value is not validated: send only 4 or 5.

## Modes

`--mode five-fan` (default) makes the firmware run its own five-fan path on a unit whose EEPROM
says four:

- `gFanNum` is forced to 5: Fan5 is driven, reported, gets its LED and is counted in failure
  detection. If Fan5 is later removed it counts as one failed fan.
- The floor stays at 20 % instead of the five-fan 30 %.
- The ladder's 3 °C jump hold is removed, so every valid reading selects its band.
- The CPU zone is switched to the firmware's unused linear algorithm, set with `--cpu-liner`
  (`'off'` keeps the stock PID).

`--mode gates` is the upstream approach: the fan count stays 4 and five checks are bypassed so
that Fan5 is reported and driven. Fan5 is not counted in failure detection in this mode.

Both modes write the ladder given by `--rise`, `--decline` and `--pwm`.

Status: a `--mode five-fan` image built with the example command below has run on an Edge 3400
(Xeon D-2145NT, five fans fitted) since 2026-12-02. At a 27–28 °C inlet the five fans settle at
about 10,400 RPM (35 %) where stock ran four at about 14,900 RPM; a 75-second 12-thread CPU load
peaked at 52 °C. The CPU zone did not come into play in that test, so its behaviour above 60 °C
is unverified. `--mode gates` reproduces the upstream image (see below) and was not flashed.

## Fan curve

Stock ladder:

```text
Rise:    27 32 36 40 255
Decline: 24 27 32 36 255
PWM:     20 50 65 80 100
```

Default ladder of this tool (upstream's):

```text
Rise:    30 35 40 46 255
Decline: 27 32 37 43 255
PWM:     20 30 45 65 100
```

On a rising reading the band is the first `i` with `rise[i] > T`; on a falling one the first
`i` with `decline[i] >= T`. The script rejects ladders that are not strictly increasing, lack
the `255` terminator, do not start at the 20 % floor, do not end at 100 %, or do not reach
100 % by 46 °C.

`--cpu-liner 'rise_head rise_tail fall_head fall_tail pwm_head pwm_tail'` (default
`60 85 55 80 20 100`): the CPU zone asks for `pwm_head` at `rise_head` °C rising linearly to
`pwm_tail` at `rise_tail` °C, and comes back down along the fall temperatures.

Lower fan speeds reduce the cooling of parts that are not in the control loop (PCH, NICs, power
supplies). Check their temperatures under load before settling on a curve.

## Patch the image

The script uses only the Python standard library. It needs a Python linked against classic zlib
to reproduce the hashes below; with zlib-ng the compressed library can differ or not fit.

Download Dell's Unified Firmware Updater for the VEP4600 (v4.3, `vep4600_ufw_4.3.zip`, SHA-256
`437944884ad859e40c9994374ce3687cc507378981627094f428899e3a4be17c`) and extract
`VEP4600-BMC-v2.30.ima` (SHA-256
`12ee276625d343299d114ea835c766a0417d97ca4abcaecdc60f4a21f293c333`). The script refuses any
other input unless `--allow-unknown-input` is given.

```sh
python3 patch-vep4600-bmc-fan5.py VEP4600-BMC-v2.30.ima -o /tmp/VEP4600-BMC-v2.30.fivefan.ima \
  --rise '26 31 34 38 255' --decline '23 28 31 35 255' --pwm '20 35 50 70 100' \
  --cpu-liner '60 85 55 80 20 100'
```

Before writing the output the script re-reads the finished image and checks that the library is
the patched one, that every header checksum and CRC is correct, and that nothing outside the
library's data and the checksum fields differs from the input.

To reproduce the upstream image (SHA-256
`b9138fa9af014db048ed15abdc5f97009c3790253f659425b03bcb9e889d0cc8`):

```sh
python3 patch-vep4600-bmc-fan5.py VEP4600-BMC-v2.30.ima -o /tmp/upstream.ima \
  --mode gates --legacy-root-checksum
```

`--legacy-root-checksum` balances the root module header through byte `+0x31`, as upstream
does. That byte is the top of the module load address (`0x81` in the stock image); the header
checksum is byte `+0x17`, which this tool uses by default.

## Flash the image

Run Dell's `Yafuflash` (from the same firmware package) on the host. Check the current slots
first, then flash the standby slot:

```sh
./Yafuflash -cd -msi VEP4600-BMC-v2.30.ima

./Yafuflash -non-interactive -cd -d 1 -mse 2 /tmp/VEP4600-BMC-v2.30.fivefan.ima -pipmi
```

`-mse 2` writes image 2; use `-mse 1` if image 2 is the active one. Then select the boot image
in the BMC web interface (Maintenance, Dual Image Configuration) and reset the BMC
(`ipmitool mc reset cold`). The host keeps running.

Dell's release notes warn that Yafuflash 4.117.7 may write the other slot than the one
requested. Run `-msi` again after flashing and before switching the boot image.

If YAFU leaves the BMC in update mode, upstream used this reset during testing:

```sh
ipmitool raw 0x06 0x02
```

## Verify

```sh
ipmitool mc info
ipmitool sdr type Fan
ipmitool raw 0x3a 0x10 0x00
```

In five-fan mode the last command returns `05`, and `Fan5` and `Fan5_Status` report like the
other four fans.
