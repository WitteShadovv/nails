# The desktop starts this at every login of the hidden session. Only the first session gets the
# color and the setup, so what the person changes later stays. $1 is the color, color.ppm one point
# of it for those that want a picture.
. /run/second/my/key; [ -z "$places" ] || exit 0
picture=/run/second/color.ppm
for desk in org.gnome.desktop org.cinnamon.desktop org.mate; do
  look() { gsettings set "$desk.background" "$1" "$2"; }
  look picture-options none; look picture-filename ''
  look color-shading-type solid; look primary-color "#$1"
done
case $XDG_CURRENT_DESKTOP in
  *GNOME*) # it begins with its overview, and a window that opens below that never gets the keyboard.
    # So this waits until the overview is there, closes it and waits until it is gone
    view() { busctl --user $1-property org.gnome.Shell /org/gnome/Shell org.gnome.Shell OverviewActive $2; }
    for want in true false; do
      i=0; until [ "$(view get)" = "b $want" ] || [ $i = 40 ]; do sleep .2; i=$((i + 1)); done
      view set 'b false'
    done ;;
  *KDE*) # it says yes also when its desktop is not there yet, so once more every five seconds
    for _ in 1 2 3 4 5 6 7 8 9 10 11 12; do plasma-apply-wallpaperimage $picture; sleep 5; done & ;;
  *LXQt*) pcmanfm-qt --set-wallpaper $picture --wallpaper-mode stretch ;;
  *XFCE*)
    for screen in $(xrandr | sed -n 's/ connected.*//p'); do
      xfconf-query -c xfce4-desktop -n -t string -s $picture \
        -p /backdrop/screen0/monitor$screen/workspace0/last-image
    done ;;
esac
for t in kgx:-- ptyxis:-- gnome-terminal:-- konsole:-e xfce4-terminal:-x mate-terminal:-x \
  qterminal:-e xterm:-e; do # the setup, in the terminal that this desktop has
  ! command -v ${t%:*} > /dev/null ||
    exec ${t%:*} ${t#*:} sh -c "sh /run/setup; exec ${SHELL:-sh}" # the window stays open
done
