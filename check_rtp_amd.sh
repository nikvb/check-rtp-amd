#!/bin/bash
# check_rtp_amd.sh - Comprehensive NOAUDIO diagnostic for ViciDial/Asterisk
# Captures SIP + RTP traffic, correlates with AMD NOAUDIO detections,
# reconstructs audio from RTP packets, and checks all common causes.
#
# Diagnoses:
#   1. Firewall blocking RTP ports
#   2. NAT/externaddr misconfiguration
#   3. Codec mismatch (no common codec)
#   4. One-way audio (RTP outbound only, none inbound)
#   5. RTP flowing but FD3/EAGI not delivering to amd.py
#   6. Comfort noise / silence-only RTP (no real audio)
#   7. SIP directmedia/canreinvite bypassing Asterisk
#
# Usage: bash check_rtp_amd.sh [capture_seconds]
# Example: bash check_rtp_amd.sh 60
#
# One-liner: curl -fsSL http://gw.724care.com/check_rtp_amd.sh | bash -s 60
#
# Run on the DIALER server (where Asterisk + amd.py runs)

CAPTURE_SECS="${1:-60}"
AMD_LOG="/var/log/asterisk/full"
RTP_CONF="/etc/asterisk/rtp.conf"
SIP_CONF="/etc/asterisk/sip.conf"
PJSIP_CONF="/etc/asterisk/pjsip.conf"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
CAPTURE_FILE="/tmp/rtp_capture_${TIMESTAMP}.pcap"
NOAUDIO_LOG="/tmp/noaudio_events_${TIMESTAMP}.txt"
REPORT_FILE="/tmp/rtp_amd_report_${TIMESTAMP}.txt"
AUDIO_DIR="/tmp/rtp_audio_${TIMESTAMP}"
SIP_CALLS="/tmp/sip_calls_${TIMESTAMP}.txt"
RTP_PER_SEC="/tmp/rtp_per_sec_${TIMESTAMP}.txt"
CHANNEL_LOG="/tmp/channels_${TIMESTAMP}.txt"

echo "============================================"
echo "  NOAUDIO Comprehensive Diagnostic Tool"
echo "============================================"
echo "Capture duration: ${CAPTURE_SECS}s"
echo "Report: $REPORT_FILE"
echo "Audio:  $AUDIO_DIR/"
echo ""

exec > >(tee "$REPORT_FILE") 2>&1

mkdir -p "$AUDIO_DIR"

PROBLEMS_FOUND=0
WARNINGS_FOUND=0

problem() { echo "  *** PROBLEM: $1"; PROBLEMS_FOUND=$(( PROBLEMS_FOUND + 1 )); }
warning() { echo "  !!! WARNING: $1"; WARNINGS_FOUND=$(( WARNINGS_FOUND + 1 )); }
ok()      { echo "  OK: $1"; }

# ============================================
# 1. Install Required Tools
# ============================================
echo "=== 1. Installing diagnostic tools ==="

for pkg in tcpdump tshark sox bc; do
    if ! command -v "$pkg" &>/dev/null; then
        echo "Installing $pkg..."
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$pkg" 2>/dev/null || \
        yum install -y -q "$pkg" 2>/dev/null || true
    fi
done

# Verify critical tools
if ! command -v tcpdump &>/dev/null; then
    echo "FATAL: tcpdump not available, cannot capture"
    exit 1
fi

HAS_TSHARK=0; command -v tshark &>/dev/null && HAS_TSHARK=1
HAS_SOX=0;    command -v sox    &>/dev/null && HAS_SOX=1
HAS_BC=0;     command -v bc     &>/dev/null && HAS_BC=1

echo "  tcpdump: YES"
echo "  tshark:  $([ $HAS_TSHARK -eq 1 ] && echo YES || echo 'NO (SIP decode + audio reconstruction disabled)')"
echo "  sox:     $([ $HAS_SOX -eq 1 ]    && echo YES || echo 'NO (WAV conversion disabled)')"
echo ""

# ============================================
# 2. RTP Port Configuration
# ============================================
echo "=== 2. RTP Port Configuration ==="
if [ -f "$RTP_CONF" ]; then
    RTP_START=$(grep -i "^rtpstart" "$RTP_CONF" | awk -F= '{print $2}' | tr -d ' ')
    RTP_END=$(grep -i "^rtpend" "$RTP_CONF" | awk -F= '{print $2}' | tr -d ' ')
    if [ -n "$RTP_START" ] && [ -n "$RTP_END" ]; then
        PORT_COUNT=$(( RTP_END - RTP_START + 1 ))
        echo "  RTP range: $RTP_START - $RTP_END ($PORT_COUNT ports)"
        if [ "$PORT_COUNT" -lt 200 ]; then
            warning "Only $PORT_COUNT RTP ports configured. May run out under load (recommend 2000+)"
        fi
    else
        warning "Could not parse rtpstart/rtpend from $RTP_CONF"
        RTP_START=10000; RTP_END=20000
        echo "  Using defaults: $RTP_START - $RTP_END"
    fi

    # Check for STUN/ICE/TURN settings
    STUN=$(grep -i "^stunaddr" "$RTP_CONF" 2>/dev/null | head -1)
    ICE=$(grep -i "^icesupport" "$RTP_CONF" 2>/dev/null | head -1)
    if [ -n "$STUN" ]; then echo "  STUN: $STUN"; fi
    if [ -n "$ICE" ]; then echo "  ICE: $ICE"; fi
else
    warning "$RTP_CONF not found"
    RTP_START=10000; RTP_END=20000
    echo "  Using defaults: $RTP_START - $RTP_END"
fi
echo ""

# ============================================
# 3. NAT / SIP Configuration Check
# ============================================
echo "=== 3. NAT & SIP Configuration ==="

# Detect public vs private IP
SERVER_IP=$(hostname -I 2>/dev/null | awk '{print $1}')
echo "  Server IP: $SERVER_IP"

# Check if behind NAT (private IP ranges)
IS_NAT=0
case "$SERVER_IP" in
    10.*|172.1[6-9].*|172.2[0-9].*|172.3[0-1].*|192.168.*) IS_NAT=1 ;;
esac

if [ "$IS_NAT" -eq 1 ]; then
    echo "  Server is on PRIVATE IP (likely behind NAT)"
fi

# Check sip.conf for NAT settings
if [ -f "$SIP_CONF" ]; then
    echo ""
    echo "  --- sip.conf key settings ---"

    EXTERNADDR=$(grep -i "^externaddr\|^externip\|^externhost" "$SIP_CONF" 2>/dev/null | head -1)
    LOCALNET=$(grep -i "^localnet" "$SIP_CONF" 2>/dev/null)
    NAT_SETTING=$(grep -i "^nat=" "$SIP_CONF" 2>/dev/null | head -1)
    DIRECTMEDIA=$(grep -i "^directmedia\|^canreinvite" "$SIP_CONF" 2>/dev/null | head -1)
    QUALIFY=$(grep -i "^qualify=" "$SIP_CONF" 2>/dev/null | head -1)

    [ -n "$EXTERNADDR" ]  && echo "  externaddr: $EXTERNADDR"
    [ -n "$LOCALNET" ]    && echo "  localnet: $LOCALNET"
    [ -n "$NAT_SETTING" ] && echo "  nat: $NAT_SETTING"
    [ -n "$DIRECTMEDIA" ] && echo "  directmedia: $DIRECTMEDIA"
    [ -n "$QUALIFY" ]     && echo "  qualify: $QUALIFY"

    # Check for problems
    if [ "$IS_NAT" -eq 1 ] && [ -z "$EXTERNADDR" ]; then
        problem "Server is behind NAT but no externaddr/externip/externhost set in sip.conf!"
        echo "         Remote endpoints won't know where to send RTP. Fix: add externaddr=<public-ip>"
    fi

    if echo "$DIRECTMEDIA" | grep -qi "yes\|canreinvite.*yes"; then
        warning "directmedia/canreinvite=yes - RTP may bypass Asterisk (FD3 won't get audio)"
        echo "         Fix: directmedia=no in sip.conf [general] section"
    fi

    if [ -z "$NAT_SETTING" ] && [ "$IS_NAT" -eq 1 ]; then
        warning "No nat= setting found but server is behind NAT. Recommended: nat=force_rport,comedia"
    fi

    # Check codecs
    echo ""
    echo "  --- Configured codecs ---"
    CODECS=$(grep -i "^allow=" "$SIP_CONF" 2>/dev/null | head -5)
    DISALLOW=$(grep -i "^disallow=" "$SIP_CONF" 2>/dev/null | head -1)
    [ -n "$DISALLOW" ] && echo "  $DISALLOW"
    [ -n "$CODECS" ] && echo "$CODECS" | while read c; do echo "  $c"; done
    if [ -z "$CODECS" ]; then
        echo "  (no explicit allow= found, using defaults)"
    fi

    # Check if ulaw/alaw is allowed (needed for RTP reconstruction)
    if echo "$CODECS" | grep -qi "ulaw"; then
        echo "  G.711 ulaw: YES (North American standard)"
    elif echo "$CODECS" | grep -qi "alaw"; then
        echo "  G.711 alaw: YES (European standard)"
    fi
fi

# Check pjsip.conf too
if [ -f "$PJSIP_CONF" ]; then
    echo ""
    echo "  --- pjsip.conf detected ---"
    PJSIP_EXTERN=$(grep -i "^external_media_address\|^external_signaling_address" "$PJSIP_CONF" 2>/dev/null)
    PJSIP_DIRECT=$(grep -i "^direct_media" "$PJSIP_CONF" 2>/dev/null | head -1)
    [ -n "$PJSIP_EXTERN" ] && echo "$PJSIP_EXTERN" | while read e; do echo "  $e"; done
    [ -n "$PJSIP_DIRECT" ] && echo "  $PJSIP_DIRECT"

    if [ "$IS_NAT" -eq 1 ] && [ -z "$PJSIP_EXTERN" ]; then
        problem "PJSIP: Server behind NAT but no external_media_address set"
    fi
    if echo "$PJSIP_DIRECT" | grep -qi "yes"; then
        warning "PJSIP: direct_media=yes - RTP bypasses Asterisk"
    fi
fi
echo ""

# ============================================
# 4. Firewall Rules Check
# ============================================
echo "=== 4. Firewall Rules (UDP RTP ports) ==="

FIREWALL_OK=1

# iptables
if command -v iptables &>/dev/null; then
    echo "--- iptables ---"
    DEFAULT_INPUT=$(iptables -L INPUT -n 2>/dev/null | head -1 | grep -oP 'policy \K\w+')
    echo "  INPUT default policy: $DEFAULT_INPUT"

    UDP_RULES=$(iptables -L INPUT -n --line-numbers 2>/dev/null | grep -i udp)
    if [ -n "$UDP_RULES" ]; then
        echo "  UDP rules:"
        echo "$UDP_RULES" | while read rl; do echo "    $rl"; done
    fi

    if [ "$DEFAULT_INPUT" = "DROP" ] || [ "$DEFAULT_INPUT" = "REJECT" ]; then
        # Check if RTP ports are explicitly allowed
        RTP_ALLOWED=$(iptables -L INPUT -n 2>/dev/null | grep -i "udp" | grep -c "$RTP_START\|dpts:.*$RTP_START")
        if [ "$RTP_ALLOWED" = "0" ]; then
            problem "iptables: Default policy $DEFAULT_INPUT but no ACCEPT rule for UDP $RTP_START:$RTP_END"
            FIREWALL_OK=0
        else
            ok "RTP ports appear allowed in iptables"
        fi
    elif [ "$DEFAULT_INPUT" = "ACCEPT" ]; then
        # Check for explicit DROP/REJECT of UDP
        UDP_DROP=$(iptables -L INPUT -n 2>/dev/null | grep -i "udp" | grep -ic "drop\|reject")
        if [ "$UDP_DROP" -gt 0 ]; then
            warning "Default ACCEPT but found $UDP_DROP UDP DROP/REJECT rules - check if they affect RTP range"
        else
            ok "Default ACCEPT, no UDP blocks"
        fi
    fi
    echo ""
fi

# firewalld
if command -v firewall-cmd &>/dev/null && systemctl is-active firewalld &>/dev/null 2>&1; then
    echo "--- firewalld (active) ---"
    ZONE=$(firewall-cmd --get-default-zone 2>/dev/null)
    PORTS=$(firewall-cmd --zone="$ZONE" --list-ports 2>/dev/null)
    echo "  Default zone: $ZONE"
    echo "  Open ports: $PORTS"
    if ! echo "$PORTS" | grep -q "$RTP_START"; then
        warning "firewalld: RTP port range $RTP_START-$RTP_END may not be open"
        FIREWALL_OK=0
    fi
    echo ""
fi

# ufw
if command -v ufw &>/dev/null && ufw status 2>/dev/null | grep -q "active"; then
    echo "--- ufw (active) ---"
    UFW_UDP=$(ufw status numbered 2>/dev/null | grep -i udp)
    if [ -n "$UFW_UDP" ]; then
        echo "$UFW_UDP" | while read rl; do echo "  $rl"; done
    else
        warning "ufw active but no UDP rules found - RTP may be blocked"
        FIREWALL_OK=0
    fi
    echo ""
fi

# nftables
if command -v nft &>/dev/null; then
    NFT_RULES=$(nft list ruleset 2>/dev/null | grep -ic "udp.*dport")
    if [ "$NFT_RULES" -gt 0 ]; then
        echo "--- nftables ---"
        echo "  UDP dport rules: $NFT_RULES"
        nft list ruleset 2>/dev/null | grep -i "udp.*dport" | head -10 | while read rl; do
            echo "    $rl"
        done
        echo ""
    fi
fi

# Quick connectivity test: check if we can receive on a random RTP port
if [ "$FIREWALL_OK" -eq 1 ]; then
    ok "No obvious firewall blocks detected"
fi
echo ""

# ============================================
# 5. Asterisk RTP Engine Check
# ============================================
echo "=== 5. Asterisk RTP Engine ==="

if command -v asterisk &>/dev/null; then
    # Check if RTP module is loaded
    RTP_MODULE=$(asterisk -rx "module show like res_rtp" 2>/dev/null | grep -c "res_rtp")
    if [ "$RTP_MODULE" -gt 0 ]; then
        ok "res_rtp_asterisk module loaded"
        asterisk -rx "module show like res_rtp" 2>/dev/null | grep "res_rtp" | while read rl; do
            echo "    $rl"
        done
    else
        problem "res_rtp_asterisk module NOT loaded! No RTP processing possible"
    fi

    # Current channels
    CALLS=$(asterisk -rx "core show channels count" 2>/dev/null | grep "active call" | awk '{print $1}')
    CHANS=$(asterisk -rx "core show channels count" 2>/dev/null | grep "active channel" | awk '{print $1}')
    echo "  Active channels: $CHANS, Active calls: $CALLS"

    # Check Asterisk version
    AST_VER=$(asterisk -rx "core show version" 2>/dev/null | head -1)
    echo "  Version: $AST_VER"
else
    warning "asterisk CLI not available"
fi
echo ""

# ============================================
# 6. Current RTP Port Usage & Network
# ============================================
echo "=== 6. Current RTP Activity ==="

# Active RTP sockets
ACTIVE_RTP=$(ss -anup 2>/dev/null | awk '{print $5}' | grep -oP ':\K[0-9]+$' | \
    awk -v s="$RTP_START" -v e="$RTP_END" '$1 >= s && $1 <= e' | wc -l)
echo "  Active UDP sockets in RTP range: $ACTIVE_RTP"

if [ "$ACTIVE_RTP" -eq 0 ] && [ "${CALLS:-0}" -gt 0 ]; then
    problem "Active calls exist but no UDP sockets in RTP range - RTP engine may be broken"
elif [ "$ACTIVE_RTP" -eq 0 ]; then
    echo "  (No active calls, so no RTP expected)"
fi

# Sample ports
echo "  Sample active RTP ports:"
ss -anup 2>/dev/null | awk '{print $5}' | grep -oP ':\K[0-9]+$' | \
    awk -v s="$RTP_START" -v e="$RTP_END" '$1 >= s && $1 <= e' | sort -n | head -5 | while read p; do
    echo "    UDP :$p"
done

# Network interfaces
echo ""
echo "  Network interfaces:"
ip -4 addr show 2>/dev/null | grep -E "inet |^[0-9]" | while read rl; do
    echo "    $rl"
done
echo ""

# ============================================
# 7. SIP+RTP Capture + AMD Monitoring
# ============================================
echo "=== 7. Live Capture ($CAPTURE_SECS seconds) ==="

# Find AMD log (prefer ViciDial AMD log, fall back to Asterisk logs)
VICIDIAL_AMD_LOG="/var/log/astguiclient/AMD_log$(date +%Y%m%d).txt"
if [ -f "$VICIDIAL_AMD_LOG" ]; then
    AMD_LOG="$VICIDIAL_AMD_LOG"
elif [ ! -f "$AMD_LOG" ]; then
    for alt in /var/log/asterisk/messages /var/log/asterisk/verbose; do
        [ -f "$alt" ] && AMD_LOG="$alt" && break
    done
fi

echo "  Capturing: SIP (5060) + RTP ($RTP_START-$RTP_END) FULL PAYLOAD"
echo "  AMD log:   $AMD_LOG"
echo "  Pcap:      $CAPTURE_FILE"
echo ""

CAPTURE_START=$(date +%s)
CAPTURE_START_FMT=$(date "+%Y-%m-%d %H:%M:%S")

# tcpdump: FULL packets (-s 0) for audio reconstruction
# Capture SIP signaling (5060) + RTP media (port range)
tcpdump -i any -n -s 0 -tt \
    "(udp portrange $RTP_START-$RTP_END) or (udp port 5060) or (tcp port 5060)" \
    -w "$CAPTURE_FILE" \
    -c 2000000 \
    &>/dev/null &
TCPDUMP_PID=$!

# Tail AMD log for NOAUDIO events
if [ -f "$AMD_LOG" ]; then
    tail -n 0 -f "$AMD_LOG" 2>/dev/null | \
        grep --line-buffered -E "NOAUDIO|NO_AUDIO|NOTSURE|End of audio stream|NO AUDIO DATA|AMDSTATUS" \
        > "$NOAUDIO_LOG" &
    TAIL_PID=$!
fi

echo "  Capturing for ${CAPTURE_SECS}s..."

# Snapshot active channels every 10s during capture
> "$CHANNEL_LOG"
ELAPSED=0
while [ "$ELAPSED" -lt "$CAPTURE_SECS" ]; do
    SLEEP_FOR=10
    [ $(( ELAPSED + SLEEP_FOR )) -gt "$CAPTURE_SECS" ] && SLEEP_FOR=$(( CAPTURE_SECS - ELAPSED ))
    sleep "$SLEEP_FOR"
    ELAPSED=$(( ELAPSED + SLEEP_FOR ))
    NOW=$(date "+%H:%M:%S")
    CUR_CALLS=$(asterisk -rx "core show channels count" 2>/dev/null | grep "active call" | awk '{print $1}')
    echo "    [$NOW] +${ELAPSED}s: ${CUR_CALLS:-?} active calls"
    echo "$(date +%s) ${CUR_CALLS:-0}" >> "$CHANNEL_LOG"
done

CAPTURE_END=$(date +%s)
CAPTURE_END_FMT=$(date "+%Y-%m-%d %H:%M:%S")

# Stop captures
kill $TCPDUMP_PID 2>/dev/null; wait $TCPDUMP_PID 2>/dev/null
kill $TAIL_PID 2>/dev/null 2>&1; wait $TAIL_PID 2>/dev/null 2>&1

echo ""
echo "  Capture window: $CAPTURE_START_FMT to $CAPTURE_END_FMT"

PCAP_SIZE=$(du -h "$CAPTURE_FILE" 2>/dev/null | cut -f1)
echo "  Pcap size: $PCAP_SIZE"
echo ""

# ============================================
# 8. RTP + NOAUDIO Correlation
# ============================================
echo "=== 8. RTP + NOAUDIO Correlation ==="

# Count RTP packets (exclude SIP)
TOTAL_RTP=$(tcpdump -r "$CAPTURE_FILE" -n "udp portrange $RTP_START-$RTP_END" 2>/dev/null | wc -l)
TOTAL_SIP=$(tcpdump -r "$CAPTURE_FILE" -n "port 5060" 2>/dev/null | wc -l)
echo "  Total RTP packets captured: $TOTAL_RTP"
echo "  Total SIP packets captured: $TOTAL_SIP"

if [ "$TOTAL_RTP" -gt 0 ] && [ "$CAPTURE_SECS" -gt 0 ]; then
    PPS=$(( TOTAL_RTP / CAPTURE_SECS ))
    echo "  Avg packet rate: ~${PPS} pps (expect ~50 pps per active call)"
fi
echo ""

# RTP per-second breakdown (for correlation)
tcpdump -r "$CAPTURE_FILE" -n "udp portrange $RTP_START-$RTP_END" -tt 2>/dev/null | \
    awk '{print int($1)}' | sort | uniq -c > "$RTP_PER_SEC"

# Inbound vs outbound RTP (one-way audio detection)
echo "--- One-way audio check ---"
if [ "$TOTAL_RTP" -gt 0 ]; then
    # Inbound = destination port in RTP range (remote sending TO us)
    INBOUND=$(tcpdump -r "$CAPTURE_FILE" -n "udp dst portrange $RTP_START-$RTP_END" 2>/dev/null | wc -l)
    # Outbound = source port in RTP range (us sending TO remote)
    OUTBOUND=$(tcpdump -r "$CAPTURE_FILE" -n "udp src portrange $RTP_START-$RTP_END" 2>/dev/null | wc -l)
    echo "  Inbound RTP (remote -> us):  $INBOUND packets"
    echo "  Outbound RTP (us -> remote): $OUTBOUND packets"

    if [ "$INBOUND" -eq 0 ] && [ "$OUTBOUND" -gt 0 ]; then
        problem "ONE-WAY AUDIO: We send RTP but receive NONE! Likely NAT/firewall blocking inbound UDP"
    elif [ "$INBOUND" -gt 0 ] && [ "$OUTBOUND" -eq 0 ]; then
        warning "One-way: We receive but don't send (unusual)"
    elif [ "$INBOUND" -gt 0 ] && [ "$OUTBOUND" -gt 0 ]; then
        RATIO=0
        [ "$OUTBOUND" -gt 0 ] && RATIO=$(( INBOUND * 100 / OUTBOUND ))
        echo "  Ratio: ${RATIO}% inbound/outbound"
        if [ "$RATIO" -lt 10 ]; then
            warning "Very low inbound ratio (${RATIO}%) - possible partial one-way audio"
        else
            ok "Two-way RTP flowing (ratio ${RATIO}%)"
        fi
    fi
else
    echo "  No RTP packets to analyze"
fi
echo ""

# NOAUDIO events
NOAUDIO_COUNT=0
if [ -f "$NOAUDIO_LOG" ]; then
    NOAUDIO_COUNT=$(grep -c "NOAUDIO\|NO_AUDIO\|NOTSURE" "$NOAUDIO_LOG" 2>/dev/null || echo 0)
fi
echo "--- NOAUDIO events during capture: $NOAUDIO_COUNT ---"

if [ "$NOAUDIO_COUNT" -gt 0 ]; then
    echo ""
    echo "Correlating each NOAUDIO event with SIP INVITE + RTP traffic:"
    echo "(VID is in SIP From display name — matching PCAP by VID)"
    echo ""

    # Pre-extract all SIP INVITEs with caller ID names from pcap (VID is in display name)
    SIP_VIDS_FILE="/tmp/sip_vids_${TIMESTAMP}.txt"
    if command -v tshark &>/dev/null; then
        tshark -r "$CAPTURE_FILE" -Y "sip.Method == INVITE" \
            -T fields -e sip.from.display -e sip.from.user -e sdp.media.port -e ip.dst -e frame.time_epoch \
            2>/dev/null > "$SIP_VIDS_FILE"
    fi

    grep -E "NOAUDIO|NO_AUDIO|NOTSURE" "$NOAUDIO_LOG" | while IFS= read -r line; do
        EVENT_TS=$(echo "$line" | grep -oP '\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}' | head -1)
        VID=$(echo "$line" | grep -oP 'V[0-9]{18,20}' | head -1)
        PHONE=$(echo "$line" | grep -oP '[0-9]{10}' | tail -1)

        [ -z "$EVENT_TS" ] && continue

        EVENT_EPOCH=$(date -d "$EVENT_TS" +%s 2>/dev/null)
        [ -z "$EVENT_EPOCH" ] && continue

        echo "  [$EVENT_TS] VID=${VID:-unknown} Phone=${PHONE:-unknown}"

        # Method 1: Match VID in SIP INVITE display name (tshark)
        SIP_MATCH=""
        SDP_PORT=""
        REMOTE_IP=""
        if [ -n "$VID" ] && [ -s "$SIP_VIDS_FILE" ]; then
            SIP_MATCH=$(grep "$VID" "$SIP_VIDS_FILE" | head -1)
            if [ -n "$SIP_MATCH" ]; then
                SDP_PORT=$(echo "$SIP_MATCH" | awk -F'\t' '{print $3}')
                REMOTE_IP=$(echo "$SIP_MATCH" | awk -F'\t' '{print $4}')
                echo "    SIP INVITE found! Remote=$REMOTE_IP SDP_RTP_port=$SDP_PORT"
            fi
        fi

        # Method 2: Fallback - search raw pcap for VID string
        if [ -z "$SIP_MATCH" ] && [ -n "$VID" ]; then
            RAW_MATCH=$(tcpdump -r "$CAPTURE_FILE" -A "port 5060" 2>/dev/null | grep -c "$VID")
            if [ "$RAW_MATCH" -gt 0 ]; then
                echo "    SIP packets with VID found (raw match: $RAW_MATCH packets)"
            else
                echo "    *** VID NOT FOUND in any SIP packet in pcap"
            fi
        fi

        # Count RTP in 5s window before event
        RTP_BEFORE=0
        for offset in 1 2 3 4 5; do
            CHECK_SEC=$(( EVENT_EPOCH - offset ))
            COUNT=$(awk -v t="$CHECK_SEC" '$2 == t {print $1}' "$RTP_PER_SEC" 2>/dev/null)
            RTP_BEFORE=$(( RTP_BEFORE + ${COUNT:-0} ))
        done

        # If we found SDP port, count RTP on that specific port
        RTP_THIS_CALL=0
        if [ -n "$SDP_PORT" ] && [ "$SDP_PORT" -gt 0 ] 2>/dev/null; then
            RTP_THIS_CALL=$(tcpdump -r "$CAPTURE_FILE" -n "udp port $SDP_PORT" 2>/dev/null | wc -l)
            echo "    RTP on SDP port $SDP_PORT: $RTP_THIS_CALL packets"
            if [ "$RTP_THIS_CALL" -gt 0 ]; then
                # Check direction
                RTP_IN=$(tcpdump -r "$CAPTURE_FILE" -n "udp dst port $SDP_PORT" 2>/dev/null | wc -l)
                RTP_OUT=$(tcpdump -r "$CAPTURE_FILE" -n "udp src port $SDP_PORT" 2>/dev/null | wc -l)
                echo "    Direction: inbound=$RTP_IN outbound=$RTP_OUT"
            fi
        fi

        RTP_AT=$(awk -v t="$EVENT_EPOCH" '$2 == t {print $1}' "$RTP_PER_SEC" 2>/dev/null)
        RTP_AT=${RTP_AT:-0}
        echo "    RTP total at event: $RTP_AT pkts | RTP 5s before: $RTP_BEFORE pkts"

        # Verdict
        if [ "$RTP_THIS_CALL" -gt 0 ]; then
            VERDICT="RTP WAS FLOWING on this call's port -> FD3/EAGI not delivering audio to amd.py"
        elif [ "$RTP_BEFORE" -gt 0 ] && [ "$RTP_THIS_CALL" -eq 0 ] && [ -n "$SDP_PORT" ]; then
            VERDICT="RTP flowing globally but NOT on this call's port $SDP_PORT -> call-specific issue"
        elif [ "$RTP_BEFORE" -gt 0 ]; then
            VERDICT="RTP flowing globally but can't isolate this call -> likely FD3/EAGI issue"
        else
            VERDICT="NO RTP at all -> Network/NAT/firewall blocking audio"
        fi
        echo "    VERDICT: $VERDICT"
        echo ""
    done

    rm -f "$SIP_VIDS_FILE" 2>/dev/null

elif [ "$NOAUDIO_COUNT" = "0" ] && [ "$TOTAL_RTP" -gt 0 ]; then
    ok "No NOAUDIO events during capture. RTP flowing normally."
    echo "  Try longer capture (e.g., 120s or 300s) to catch NOAUDIO events."
elif [ "$NOAUDIO_COUNT" = "0" ] && [ "$TOTAL_RTP" = "0" ]; then
    echo "  No NOAUDIO events and no RTP packets. Were there active calls?"
fi
echo ""

# ============================================
# 9. RTP Traffic Summary
# ============================================
echo "=== 9. RTP Traffic Summary ==="
if [ "$TOTAL_RTP" -gt 0 ]; then
    echo "--- Top 20 source IPs sending RTP ---"
    tcpdump -r "$CAPTURE_FILE" -n "udp portrange $RTP_START-$RTP_END" 2>/dev/null | \
        awk '{print $3}' | grep -oP '^[0-9.]+' | sort | uniq -c | sort -rn | head -20 | \
        while read cnt ip; do
            echo "  $ip: $cnt packets"
        done

    echo ""
    echo "--- RTP per-second distribution ---"
    awk '{print $1}' "$RTP_PER_SEC" | sort -n | awk '
    BEGIN {min=999999; max=0; sum=0; n=0}
    {sum+=$1; n++; if($1<min)min=$1; if($1>max)max=$1}
    END {if(n>0) printf "  min=%d avg=%d max=%d (over %d seconds)\n", min, sum/n, max, n}'

    echo ""
    echo "--- Top destination ports (inbound RTP) ---"
    tcpdump -r "$CAPTURE_FILE" -n "udp dst portrange $RTP_START-$RTP_END" 2>/dev/null | \
        awk '{print $5}' | grep -oP '\d+$' | sort | uniq -c | sort -rn | head -10 | \
        while read cnt port; do
            echo "  port $port: $cnt packets"
        done
fi
echo ""

# ============================================
# 10. SIP Call Correlation
# ============================================
echo "=== 10. SIP Call Correlation ==="
if [ "$HAS_TSHARK" -eq 1 ] && [ -f "$CAPTURE_FILE" ]; then

    # Extract SIP INVITEs: timestamp, caller, callee, Call-ID, SDP RTP port
    tshark -r "$CAPTURE_FILE" -Y "sip.Method == INVITE && !sip.CSeq.method" \
        -T fields \
        -e frame.time_epoch \
        -e sip.from.user \
        -e sip.to.user \
        -e sip.Call-ID \
        -e sdp.media.port \
        -E separator='|' 2>/dev/null > "$SIP_CALLS"

    SIP_COUNT=$(wc -l < "$SIP_CALLS" 2>/dev/null || echo 0)
    echo "  SIP INVITEs captured: $SIP_COUNT"

    if [ "$SIP_COUNT" -gt 0 ]; then
        echo ""
        echo "  Calls (caller ID from SIP From header → contains lead_id at chars 10-20):"
        head -30 "$SIP_CALLS" | while IFS='|' read -r epoch from_user to_user call_id rtp_port; do
            TS=$(date -d "@${epoch%.*}" "+%H:%M:%S" 2>/dev/null || echo "$epoch")
            echo "    [$TS] From=$from_user To=$to_user RTPport=$rtp_port"
        done
        [ "$SIP_COUNT" -gt 30 ] && echo "    ... and $(( SIP_COUNT - 30 )) more"
    fi

    # RTP stream summary
    echo ""
    echo "--- RTP streams (tshark analysis) ---"
    tshark -r "$CAPTURE_FILE" -q -z rtp,streams 2>/dev/null | head -40
else
    [ "$HAS_TSHARK" -eq 0 ] && echo "  tshark not available - install for SIP/RTP decoding"
fi
echo ""

# ============================================
# 11. Reconstruct Audio from RTP (NOAUDIO calls)
# ============================================
echo "=== 11. RTP Audio Reconstruction ==="

if [ "$HAS_TSHARK" -eq 0 ]; then
    echo "  SKIP: tshark not installed. Install: apt-get install -y tshark"
elif [ "$NOAUDIO_COUNT" = "0" ]; then
    echo "  No NOAUDIO events to reconstruct."
elif [ "$TOTAL_RTP" = "0" ]; then
    echo "  No RTP packets captured - nothing to reconstruct."
else
    echo "  Extracting audio from RTP packets for NOAUDIO events..."
    echo "  Output: $AUDIO_DIR/"
    echo ""

    RECONSTRUCTED=0
    NO_RTP_RECON=0
    SILENCE_ONLY=0

    grep -E "NOAUDIO|NO_AUDIO|NOTSURE" "$NOAUDIO_LOG" | while IFS= read -r line; do
        EVENT_TS=$(echo "$line" | grep -oP '\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}' | head -1)
        VID=$(echo "$line" | grep -oP 'V[0-9]{18,20}' | head -1)
        [ -z "$EVENT_TS" ] && continue
        EVENT_EPOCH=$(date -d "$EVENT_TS" +%s 2>/dev/null)
        [ -z "$EVENT_EPOCH" ] && continue

        # Check if RTP was flowing
        RTP_BEFORE=0
        for offset in 1 2 3 4 5; do
            CHECK_SEC=$(( EVENT_EPOCH - offset ))
            COUNT=$(awk -v t="$CHECK_SEC" '$2 == t {print $1}' "$RTP_PER_SEC" 2>/dev/null)
            RTP_BEFORE=$(( RTP_BEFORE + ${COUNT:-0} ))
        done

        if [ "$RTP_BEFORE" = "0" ]; then
            echo "  [$EVENT_TS] VID=${VID:-?} - No RTP, skip"
            continue
        fi

        # RTP was flowing - extract audio
        WINDOW_START=$(( EVENT_EPOCH - 10 ))
        WINDOW_END=$(( EVENT_EPOCH + 2 ))
        LABEL="${VID:-noaudio_$(date -d "$EVENT_TS" +%H%M%S 2>/dev/null || echo unknown)}"
        HEX_FILE="$AUDIO_DIR/${LABEL}.hex"
        RAW_FILE="$AUDIO_DIR/${LABEL}.raw"
        WAV_FILE="$AUDIO_DIR/${LABEL}.wav"

        echo "  [$EVENT_TS] VID=${VID:-?} - RTP flowing ($RTP_BEFORE pkts), extracting..."

        # Extract RTP payload (inbound only - audio FROM remote TO us)
        tshark -r "$CAPTURE_FILE" \
            -Y "rtp && frame.time_epoch >= $WINDOW_START && frame.time_epoch <= $WINDOW_END && udp.dstport >= $RTP_START && udp.dstport <= $RTP_END" \
            -T fields -e rtp.payload \
            -o "rtp.heuristic_rtp:TRUE" \
            2>/dev/null | tr -d ':' | grep -v '^$' > "$HEX_FILE"

        HEX_LINES=$(wc -l < "$HEX_FILE" 2>/dev/null || echo 0)

        if [ "$HEX_LINES" -lt 10 ]; then
            echo "    Only $HEX_LINES RTP packets in window - insufficient"
            rm -f "$HEX_FILE" 2>/dev/null
            continue
        fi

        # Convert hex to raw binary
        xxd -r -p "$HEX_FILE" > "$RAW_FILE" 2>/dev/null
        RAW_SIZE=$(stat -c%s "$RAW_FILE" 2>/dev/null || echo 0)
        rm -f "$HEX_FILE" 2>/dev/null

        if [ "$RAW_SIZE" -lt 100 ]; then
            echo "    Payload too small ($RAW_SIZE bytes)"
            rm -f "$RAW_FILE" 2>/dev/null
            continue
        fi

        # Check for silence: if >90% of bytes are 0xFF (ulaw silence) or 0xD5 (alaw silence)
        SILENCE_BYTES=$(od -A x -t x1 "$RAW_FILE" 2>/dev/null | tr ' ' '\n' | grep -ic "^ff$\|^d5$\|^7f$")
        TOTAL_BYTES_CHECK=$(od -A x -t x1 "$RAW_FILE" 2>/dev/null | tr ' ' '\n' | grep -c "^[0-9a-f][0-9a-f]$")
        SILENCE_PCT=0
        if [ "$TOTAL_BYTES_CHECK" -gt 0 ]; then
            SILENCE_PCT=$(( SILENCE_BYTES * 100 / TOTAL_BYTES_CHECK ))
        fi

        # Convert to WAV
        if [ "$HAS_SOX" -eq 1 ]; then
            # Try G.711 ulaw first (standard in North America)
            sox -t raw -r 8000 -c 1 -e u-law "$RAW_FILE" "$WAV_FILE" 2>/dev/null
            if [ $? -ne 0 ]; then
                # Try G.711 alaw
                sox -t raw -r 8000 -c 1 -e a-law "$RAW_FILE" "${WAV_FILE%.wav}_alaw.wav" 2>/dev/null
                [ -f "${WAV_FILE%.wav}_alaw.wav" ] && WAV_FILE="${WAV_FILE%.wav}_alaw.wav"
            fi
        fi

        if [ -f "$WAV_FILE" ]; then
            DURATION="?"
            [ "$HAS_BC" -eq 1 ] && DURATION=$(echo "scale=1; $RAW_SIZE / 8000" | bc 2>/dev/null)
            WAV_SIZE=$(stat -c%s "$WAV_FILE" 2>/dev/null || echo 0)

            if [ "$SILENCE_PCT" -gt 90 ]; then
                echo "    -> $WAV_FILE (${DURATION}s) SILENCE: ${SILENCE_PCT}% silence bytes"
                echo "       RTP was flowing but payload is silence/comfort noise"
            else
                echo "    -> $WAV_FILE (${DURATION}s, $HEX_LINES pkts, ${SILENCE_PCT}% silence)"
                echo "       REAL AUDIO present in RTP! FD3/EAGI did not deliver it to amd.py"
            fi
        else
            echo "    -> Raw: $RAW_FILE ($RAW_SIZE bytes) - WAV conversion unavailable"
        fi

        # Clean up raw file if WAV exists
        [ -f "$WAV_FILE" ] && rm -f "$RAW_FILE" 2>/dev/null

        echo ""
    done

    echo "Reconstructed files:"
    ls -la "$AUDIO_DIR"/ 2>/dev/null | grep -v "^total\|^d" || echo "  (none)"
fi
echo ""

# ============================================
# 12. AMD Client Info
# ============================================
echo "=== 12. AMD Client (amd.py) ==="
AMD_PY="/var/lib/asterisk/agi-bin/amd.py"
if [ -f "$AMD_PY" ]; then
    # WebSocket URL
    WS_URL=$(grep -oP 'WS_ENDPOINT\s*=\s*"[^"]+"|WEBSOCKET_URL\s*=\s*"[^"]+"' "$AMD_PY" | grep -oP '"[^"]+"' | tr -d '"')
    echo "  WebSocket: $WS_URL"

    # Timeouts
    echo "  Timeouts:"
    grep -E "TIMEOUT|MAX_WAIT|CONNECTION_TIMEOUT" "$AMD_PY" | grep -v "^#\|^[[:space:]]*#" | head -5 | while read rl; do
        echo "    $rl"
    done

    # No audio streak
    echo "  Audio streak settings:"
    grep "no_audio_streak" "$AMD_PY" | grep -v "^#\|^[[:space:]]*#" | head -3 | while read rl; do
        echo "    $rl"
    done

    # SEND_TIMES if present
    SEND_TIMES=$(grep "SEND_TIMES" "$AMD_PY" | grep -v "^#" | head -1)
    [ -n "$SEND_TIMES" ] && echo "  $SEND_TIMES"

    # FD3 handling
    FD3=$(grep -c "fd.*3\|os.read.*3\|fcntl.*3" "$AMD_PY" 2>/dev/null)
    echo "  FD3 references: $FD3"

    echo "  md5: $(md5sum "$AMD_PY" | awk '{print $1}')"
    echo "  size: $(stat -c%s "$AMD_PY" 2>/dev/null) bytes, $(wc -l < "$AMD_PY") lines"
else
    warning "amd.py not found at $AMD_PY"
fi
echo ""

# ============================================
# 13. SUMMARY & RECOMMENDATIONS
# ============================================
echo "============================================"
echo "  DIAGNOSTIC SUMMARY"
echo "============================================"
echo ""
echo "Configuration:"
echo "  RTP range:         $RTP_START - $RTP_END"
echo "  Active RTP ports:  $ACTIVE_RTP"
echo "  Server IP:         ${SERVER_IP:-unknown}"
echo "  Behind NAT:        $([ "$IS_NAT" -eq 1 ] && echo 'YES' || echo 'NO')"
echo ""
echo "Capture ($CAPTURE_SECS seconds):"
echo "  RTP packets:       ${TOTAL_RTP:-0} (inbound: ${INBOUND:-?}, outbound: ${OUTBOUND:-?})"
echo "  SIP packets:       ${TOTAL_SIP:-0}"
echo "  NOAUDIO events:    ${NOAUDIO_COUNT:-0}"
echo ""
echo "Issues found:        $PROBLEMS_FOUND problems, $WARNINGS_FOUND warnings"
echo ""

if [ "$PROBLEMS_FOUND" -gt 0 ] || [ "$WARNINGS_FOUND" -gt 0 ]; then
    echo "RECOMMENDATIONS:"
    if [ "$IS_NAT" -eq 1 ]; then
        grep -qi "externaddr\|externip\|externhost" "$SIP_CONF" 2>/dev/null || \
            echo "  1. Add externaddr=<PUBLIC_IP> to sip.conf [general]"
        grep -qi "nat=.*force_rport" "$SIP_CONF" 2>/dev/null || \
            echo "  2. Set nat=force_rport,comedia in sip.conf [general]"
        grep -qi "localnet" "$SIP_CONF" 2>/dev/null || \
            echo "  3. Add localnet=${SERVER_IP%.*}.0/255.255.255.0 to sip.conf"
    fi
    if echo "$DIRECTMEDIA" | grep -qi "yes\|canreinvite.*yes" 2>/dev/null; then
        echo "  4. Set directmedia=no (or canreinvite=no) in sip.conf to keep RTP through Asterisk"
    fi
    if [ "${INBOUND:-0}" -eq 0 ] && [ "${OUTBOUND:-0}" -gt 0 ]; then
        echo "  5. ONE-WAY AUDIO: Check firewall allows inbound UDP $RTP_START-$RTP_END"
        echo "     iptables -I INPUT -p udp --dport $RTP_START:$RTP_END -j ACCEPT"
    fi
fi

echo ""
echo "Files:"
echo "  Report:    $REPORT_FILE"
echo "  Pcap:      $CAPTURE_FILE ($PCAP_SIZE)"
echo "  NOAUDIO:   $NOAUDIO_LOG"
echo "  Audio:     $AUDIO_DIR/"
echo ""
echo "Interpretation:"
echo "  NOAUDIO + RTP flowing + real audio in WAV = FD3/EAGI problem"
echo "  NOAUDIO + RTP flowing + silence in WAV    = Remote sent silence/CN only"
echo "  NOAUDIO + NO RTP inbound                  = NAT/firewall blocking"
echo "  NOAUDIO + ZERO RTP both ways              = Network/routing problem"
echo "  No NOAUDIO events                         = System healthy during capture"
echo ""
echo "Play reconstructed audio:"
echo "  aplay $AUDIO_DIR/<VID>.wav"
echo "  scp $AUDIO_DIR/*.wav user@laptop:/tmp/  # then play locally"
echo ""
echo "Alternative tools for ongoing monitoring:"
echo "  pcapsipdump -i eth0 -d /tmp/sip_wav/ -T 120  # Auto-record each call to WAV"
echo "  sngrep                                        # Real-time SIP flow viewer"
echo "============================================"

# Cleanup temp files
rm -f "$RTP_PER_SEC" "$CHANNEL_LOG" 2>/dev/null
