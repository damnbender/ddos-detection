## Force Zeek to flush logs and close connections aggressively

redef Log::default_rotation_interval = 0sec;
redef Log::flush_interval = 0.5sec;

## Close UDP connections after 1 second of inactivity
redef udp_inactivity_timeout = 1sec;

## Close ICMP connections after 1 second of inactivity
redef icmp_inactivity_timeout = 1sec;

## Reduce TCP inactivity timeout too
redef tcp_inactivity_timeout = 5sec;

## Force partial connections to be logged faster
redef tcp_attempt_delay = 1sec;
