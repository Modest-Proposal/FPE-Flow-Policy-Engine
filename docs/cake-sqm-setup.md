# CAKE SQM Setup (OpenWrt)

FPE marks DSCP on your flows — **CAKE** does the actual queueing. OpenWrt's built-in `sqm-scripts` (`layer_cake.qos`) has zero resident daemon overhead and is the simplest drop-in companion. Other QoS managers (such as `qosmate`, `qosify`, or custom CAKE setups) can also be used alongside FPE as long as CAKE DSCP wash is off, conflicting DSCP/nftables/`ctinfo` remarking is disabled, and they do not flush or replace FPE's `clsact`/TCX hooks.

> **Two requirements before starting:**
> 1. **Disable flow offloading** (`flow_offloading=0` and `flow_offloading_hw=0` in `/etc/config/firewall`, or **Network → Firewall → Routing/NAT Offloading**). Offloaded flows bypass Linux TC ingress and `AF_PACKET`, preventing DPI classification and DSCP marking.
> 2. **Keep CAKE DSCP wash / squash OFF** — washing DSCP inside CAKE strips FPE's markings.

## Option A: Copy-Paste UCI Script (Fastest)

Install `sqm-scripts` (`apk add sqm-scripts luci-app-sqm` on OpenWrt 25.12), edit the four values at the top for your WAN interface and ~85–90% of your measured download/upload speeds (in kbit/s), and paste into an SSH session on your router:

```sh
WAN_IF="eth1"          # Your WAN interface (check with: uci get network.wan.device)
DOWN_KBIT="90000"      # ~85-90% of your download speed in kbit/s (e.g. 90000 = 90 Mbit/s)
UP_KBIT="25000"        # ~85-90% of your upload speed in kbit/s   (e.g. 25000 = 25 Mbit/s)
OVERHEAD="44"          # Typical: 44 (fiber/Ethernet/unknown), 34 (VDSL2/PPPoE), 18 (DOCSIS)

uci -q get sqm.@queue[0] >/dev/null || uci add sqm queue >/dev/null
uci set sqm.@queue[0].enabled='1'
uci set sqm.@queue[0].interface="$WAN_IF"
uci set sqm.@queue[0].download="$DOWN_KBIT"
uci set sqm.@queue[0].upload="$UP_KBIT"
uci set sqm.@queue[0].qdisc='cake'
uci set sqm.@queue[0].script='layer_cake.qos'
uci set sqm.@queue[0].qdisc_advanced='1'
uci set sqm.@queue[0].squash_dscp='0'
uci set sqm.@queue[0].squash_ingress='0'
uci set sqm.@queue[0].ingress_ecn='ECN'
uci set sqm.@queue[0].egress_ecn='NOECN'
uci set sqm.@queue[0].qdisc_really_really_advanced='1'
uci set sqm.@queue[0].iqdisc_opts='nat dual-dsthost ingress diffserv4'
uci set sqm.@queue[0].eqdisc_opts='nat dual-srchost diffserv4'
uci set sqm.@queue[0].linklayer='ethernet'
uci set sqm.@queue[0].linklayer_adaptation_mechanism='cake'
uci set sqm.@queue[0].overhead="$OVERHEAD"
uci commit sqm
/etc/init.d/sqm enable
/etc/init.d/sqm restart
```

Want 8 priority tins instead of 4? Replace `diffserv4` with `diffserv8` in both `iqdisc_opts` and `eqdisc_opts` — the included starter policy works with both.

## Option B: LuCI Walkthrough (`luci-app-sqm`)

1. Install SQM (`apk add sqm-scripts luci-app-sqm`) and open **Network → SQM QoS** in LuCI.
2. **Basic Settings tab:**
   - Check **Enable this SQM instance**.
   - Select your **Interface name** (your WAN device, e.g., `eth1` or `pppoe-wan`).
   - Set **Download speed** and **Upload speed** (in kbit/s) to ~85–90% of your real link speeds.
3. **Queue Discipline tab:**
   - **Queuing discipline:** `cake`
   - **Queue setup script:** `layer_cake.qos` *(do not use `piece_of_cake.qos`, which ignores DSCP tins)*.
   - Check **Show and Use Advanced Configuration** and set:
     - **Squash DSCP on inbound packets (ingress):** `DO NOT squash`
     - **Ignore DSCP on ingress:** `Allow`
   - Check **Show and Use Dangerous Configuration** and set:
     - **Advanced option string to pass to the ingress queueing disciplines:** `nat dual-dsthost ingress diffserv4`
     - **Advanced option string to pass to the egress queueing disciplines:** `nat dual-srchost diffserv4`
4. **Link Layer Adaptation tab:**
   - Choose **Ethernet with overhead**, set **Linklayer adaptation mechanism** to `cake`, and enter your per-packet overhead (`44` for fiber/Ethernet/unknown, `34` for VDSL2/PPPoE, or `18` for DOCSIS).
5. Click **Save & Apply**, then open **Network → Flow Policy Engine → Queues** to verify your CAKE tins (**Bulk**, **Best Effort**, **Video**, **Voice**) are active and counting traffic.
