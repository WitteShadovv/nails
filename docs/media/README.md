# README media

The README has no recording of a session yet. The earlier pictures showed the
sessions of releases before 0.4.0 and were removed.

A new recording should come from a VM test of the entry, so that it cannot show a
step that did not happen. It should show:

1. `nails check` on the decoy, ending in "Ready"
2. `nails activate`, its question and the answer `yes`
3. the hidden system's login and its [marker](../gui.md#the-session-marker)
4. `sudo /nails deactivate`
5. the decoy after the next power-on

`brand/` holds the images for places outside the docs
([its README](brand/README.md)).
