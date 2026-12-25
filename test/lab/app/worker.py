import os, socket, sys, time
n = 0
while True:
    n += 1
    try: socket.create_connection((os.environ.get("REDIS_HOST", "redis"), 6379), 3).close(); ok = "redis ok"
    except OSError as e: ok = "redis down: %s" % e
    print("job %d done (%s)" % (n, ok), flush=True)
    if os.environ.get("EXIT_AFTER") and n >= int(os.environ["EXIT_AFTER"]): sys.exit(3)
    time.sleep(float(os.environ.get("EVERY", "5")))
