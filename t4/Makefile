# Builds every P4 variant into build/.
#   make            features.p4 + main_none (no model) + basic
#   make dt rf      main with the generated decision tree / random forest
#   make harness    equivalence harness for both models
# Compile time and JSON size of each build are appended to build/compile_times.txt.
P4C   = p4c-bm2-ss
P4DIR = p4
BUILD = build
COMMON = $(P4DIR)/features.p4

define compile
	@mkdir -p $(BUILD)
	@start=$$(date +%s.%N); \
	$(P4C) --p4v 16 -I $(P4DIR) $(2) -o $(BUILD)/$(1).json \
	  --p4runtime-files $(BUILD)/$(1).p4info.txtpb $(3) && \
	end=$$(date +%s.%N); \
	echo "$(1) $$(echo "$$end - $$start" | bc) s $$(stat -c %s $(BUILD)/$(1).json) bytes" | tee -a $(BUILD)/compile_times.txt
endef

all: main_none basic

$(P4DIR)/features.p4: features.yaml ml/p4gen.py
	python3 ml/p4gen.py features

main_none: $(COMMON)
	$(call compile,main_none,,$(P4DIR)/main.p4)
dt: $(COMMON) $(P4DIR)/model_dt.p4
	$(call compile,main_dt,-DMODEL_DT,$(P4DIR)/main.p4)
rf: $(COMMON) $(P4DIR)/model_rf.p4
	$(call compile,main_rf,-DMODEL_RF,$(P4DIR)/main.p4)
# worst case for experiment A: the model on every eligible c2s packet (PLAN.md's original design)
every: $(COMMON) $(P4DIR)/model_dt.p4 $(P4DIR)/model_rf.p4
	$(call compile,main_dt_every,-DMODEL_DT -DCLASSIFY_EVERY,$(P4DIR)/main.p4)
	$(call compile,main_rf_every,-DMODEL_RF -DCLASSIFY_EVERY,$(P4DIR)/main.p4)
basic:
	$(call compile,basic,,$(P4DIR)/basic.p4)
harness: $(COMMON)
	$(call compile,harness_dt,-DMODEL_DT,$(P4DIR)/harness.p4)
	$(call compile,harness_rf,-DMODEL_RF,$(P4DIR)/harness.p4)

clean:
	rm -f $(BUILD)/*.json $(BUILD)/*.txtpb $(BUILD)/compile_times.txt

.PHONY: all main_none dt rf every basic harness clean
