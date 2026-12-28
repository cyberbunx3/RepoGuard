"""RepoGuard: Inspect before you trust."""

__all__ = ["inspect_folder", "inspect_url"]


def __getattr__(name: str):
    if name == "inspect_folder":
        from repoguard.workers.inspection import inspect_folder
        return inspect_folder
    if name == "inspect_url":
        from repoguard.session import inspect_url
        return inspect_url
    raise AttributeError(name)
