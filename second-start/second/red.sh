# The desktop starts this at every login of the hidden session, so that it is red at a glance.
look() { gsettings set org.gnome.desktop."$1" "$2" "$3"; }
look background picture-options none; look background color-shading-type solid
look background primary-color '#7a0000'
look interface accent-color red
