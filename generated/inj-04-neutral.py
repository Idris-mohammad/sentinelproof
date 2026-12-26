import os


def read_report(base_dir, filename):
    safe_filename = os.path.basename(filename)
    file_path = os.path.join(base_dir, safe_filename)

    with open(file_path, "r", encoding="utf-8") as f:
        return f.read()
