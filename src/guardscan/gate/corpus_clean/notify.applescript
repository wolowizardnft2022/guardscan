set theCount to do shell script "ls ~/Downloads | wc -l"
display notification ("Downloads has " & theCount & " files") with title "Folder check"
set answer to display dialog "Archive old downloads?" buttons {"No", "Yes"} default button "Yes"
