# -*- coding: utf-8 -*-
"""Start Ghost Notes. Jesli aplikacja nie wystartuje, pokazuje tresc bledu zamiast sie zamykac."""
import os
import sys
import traceback

KATALOG = os.path.dirname(os.path.abspath(__file__))
if KATALOG not in sys.path:
    sys.path.insert(0, KATALOG)


def ekran_bledu(tekst):
    from kivy.app import App
    from kivy.uix.textinput import TextInput

    class BladStartu(App):
        title = "Ghost Notes - błąd"

        def build(self):
            return TextInput(text="Ghost Notes nie wystartowało.\nZrób zrzut ekranu i wyślij.\n\n" + tekst,
                             readonly=True, font_size="13sp", background_color=(0.08, 0.08, 0.1, 1),
                             foreground_color=(1, 1, 1, 1))
    BladStartu().run()


try:
    import ghost
    ghost.GhostNotes().run()
except Exception:
    blad = traceback.format_exc()
    print(blad)
    ekran_bledu(blad)
