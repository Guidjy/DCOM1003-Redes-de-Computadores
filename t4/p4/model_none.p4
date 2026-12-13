// Placeholder model: never anomalous. Used before training and for the P1 variant.
control Model(in features_t f, out bit<1> label) {
    apply { label = 0; }
}
