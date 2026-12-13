# Deliberately small and breakable (PLAN.md): 4 sync workers (vulnerable to slowloris)
# and a small listen backlog. Run with SYN cookies disabled in srv's namespace.
bind = "0.0.0.0:80"
workers = 4
worker_class = "sync"
backlog = 64
timeout = 30
keepalive = 2
accesslog = None
errorlog = "-"
loglevel = "warning"
