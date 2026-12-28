# Never call eval(user_input) or os.system(cmd) here.
import subprocess


def greet(name):
    message = "Do not use exec() or eval() on untrusted text."
    subprocess.run(["echo", "hello"], check=True)
    return f"Hello {name}. {message}"
