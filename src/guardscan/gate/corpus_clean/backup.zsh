#!/bin/zsh
# Nightly rsync of the projects folder.
setopt err_exit
src="$HOME/Projects/"
dest="/Volumes/Backup/projects-$(date +%F)"
mkdir -p "$dest"
rsync -a --delete --exclude node_modules "$src" "$dest"
print -P "%F{green}backup complete%f -> $dest"
