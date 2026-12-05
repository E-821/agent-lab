# Learning notes: beaconing detection

## How it works
Malware often phones home on a timer. Humans browse in bursts; implants tick like a clock.
We group connections by source/destination/port, take the gaps between them, and measure how
uniform the gaps are. Coefficient of variation (std/mean) near 0 means very regular. Because a
missed check-in creates one huge gap that ruins the mean/std, we also use median absolute deviation, which ignores outliers.

## Key concept
Behavioural detection: look at *how* traffic behaves (timing) rather than *what* it contains (signatures, IPs), so it works on encrypted traffic. Attackers counter with jitter, which is why thresholds matter.

## Interview questions
1. **Why use inter-arrival times instead of blocklisting IPs?** IPs/domains rotate cheaply and traffic is encrypted; timing regularity persists across infrastructure changes.
2. **What is jitter and how does it affect this detector?** Beacons add random variation to their sleep time. Higher jitter raises CV, so a fixed threshold misses it; you'd use a wider threshold, frequency analysis (FFT), or longer windows, at the cost of false positives.
3. **What false positives would you expect and how reduce them?** NTP, software updates, health checks, telemetry. Allowlist known destinations, require rarity of destination across the fleet, and combine with other signals (bytes consistency, DNS age).
