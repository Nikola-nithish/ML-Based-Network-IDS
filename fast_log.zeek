# Explicitly load the base frameworks first
@load base/frameworks/logging
@load base/protocols/conn

# Now we can redefine the variables because they exist
redef Log::default_flush_interval = 1sec;
redef TCP::default_inactivity_timeout = 5sec;
