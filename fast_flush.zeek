## Force Zeek to flush conn.log every 1 second
## This ensures UDP and ICMP connections appear in the log quickly
## instead of being buffered until the connection ends

redef Log::default_rotation_interval = 0sec;
redef Log::flush_interval = 1sec;

## Reduce the UDP inactivity timeout so Zeek closes
## UDP "connections" faster and logs them sooner
redef udp_inactivity_timeout = 2sec;

## Same for ICMP
redef icmp_inactivity_timeout = 2sec;
