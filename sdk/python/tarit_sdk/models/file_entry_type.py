from typing import Literal

FileEntryType = Literal["dir", "file", "other", "symlink"]

FILE_ENTRY_TYPE_VALUES: set[FileEntryType] = {
    "dir",
    "file",
    "other",
    "symlink",
}


def check_file_entry_type(value: str) -> FileEntryType:
    if value in FILE_ENTRY_TYPE_VALUES:
        return value
    raise TypeError(f"Unexpected value {value!r}. Expected one of {FILE_ENTRY_TYPE_VALUES!r}")
