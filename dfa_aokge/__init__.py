"""
DFA-AOKGE: Digital Forensic Architecture using Authentication with
Optimal Key Generation based Encryption.

Python implementation (2025) of the secure storage model described in
Alashjaee & Alqahtani, "Improving Digital Forensic Security: A Secure
Storage Model With Authentication and Optimal Key Generation Based
Encryption", IEEE Access, vol. 12, 2024.

Components
----------
* ``eeo``        - Enhanced Equilibrium Optimizer (Levy-flight initialisation +
                   reinforced exploration with tournament selection).
* ``keygen``     - Optimal key generation: EEO searches for high-quality key
                   material which is then expanded with HKDF.
* ``sbvm``       - Secure Block Verification Mechanism: circle-equation based
                   user authentication (ID, PW, SC, time stamp) and HMAC
                   sealing / verification of ledger blocks.
* ``mhe``        - Multikey (additively) homomorphic encryption.  Ciphertexts
                   produced under different parties' keys can be combined and
                   decrypted only with the whole set of secret keys.
* ``blockchain`` - Local hash-chained ledger plus a simulated peer network
                   that stores replicated ciphertext shards (local storage
                   stands in for the cloud server of the paper).
* ``storage``    - ``DFAAOKGE`` facade that wires all of the above into the
                   evidence store / retrieve / verify / audit pipeline.
* ``benchmark``  - Reproduces the paper's metrics (RT, EIT, EVT, KGT, ET, DT)
                   for growing numbers of users.
"""

__version__ = "1.0.0"
__year__ = 2025

from .storage import DFAAOKGE  # noqa: E402,F401

__all__ = ["DFAAOKGE", "__version__", "__year__"]
