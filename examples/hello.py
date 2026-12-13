"""A small SATANOBF demonstration input."""

def build_message(name: str) -> str:
    greeting = "Hello"
    punctuation = "!"
    message = f"{greeting}, {name}{punctuation}"
    return message


if __name__ == "__main__":
    print(build_message("SATANOBF"))
