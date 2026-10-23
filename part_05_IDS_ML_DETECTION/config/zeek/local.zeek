# JSON connection telemetry for the Honeypot monitoring interface.
@load policy/tuning/json-logs
@load policy/protocols/conn/community-id-logging

redef Site::local_nets += { 172.20.0.0/16, 172.21.0.0/16 };
redef LogAscii::json_timestamps = JSON::TS_ISO8601;
