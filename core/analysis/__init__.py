"""Постоянная база анализа прошивок (IR), слои аннотаций, статический анализ и чанкинг."""

from core.analysis.analysis_db import (
    LAYER_PRIORITY,
    AnalysisDB,
    AnnotationLayer,
    CommentEntry,
    CommentVerbosity,
    DataTypeRecord,
    FindingRecord,
    FunctionRecord,
    LayeredValue,
    MemoryRegion,
    SymbolAnnotation,
    is_valid_identifier,
    normalize_address,
)
from core.analysis.avr_hardware_defs import HardwareDefs, RegisterInfo, get_hardware_defs
from core.analysis.binary_inspector import (
    BinaryInspector,
    EntropyBlock,
    ExtractedString,
    shannon_entropy,
)
from core.analysis.c_skeleton import generate_c_skeleton
from core.analysis.chunker import CodeChunk, chunk_asm_by_functions, chunk_text
from core.analysis.code_tools import (
    extract_asm_label,
    extract_asm_line_address,
    extract_cpp_outline,
    find_asm_symbol_line,
    find_cpp_definition,
)
from core.analysis.dataflow import (
    FunctionDataFlow,
    FunctionSignature,
    analyze_function_dataflow,
    infer_function_signature,
)
from core.analysis.deep_passes import DataFlowAndAbiPass, StructuresAndTablesPass
from core.analysis.static_analyzer import (
    AnalysisCancelled,
    AnalysisContext,
    AnalysisPass,
    StaticAnalysisPipeline,
    StaticAnalysisReport,
)

__all__ = [
    "LAYER_PRIORITY",
    "AnalysisCancelled",
    "AnalysisContext",
    "AnalysisDB",
    "AnalysisPass",
    "AnnotationLayer",
    "BinaryInspector",
    "CodeChunk",
    "CommentEntry",
    "CommentVerbosity",
    "DataFlowAndAbiPass",
    "DataTypeRecord",
    "EntropyBlock",
    "ExtractedString",
    "FindingRecord",
    "FunctionDataFlow",
    "FunctionRecord",
    "FunctionSignature",
    "HardwareDefs",
    "LayeredValue",
    "MemoryRegion",
    "RegisterInfo",
    "StaticAnalysisPipeline",
    "StaticAnalysisReport",
    "StructuresAndTablesPass",
    "SymbolAnnotation",
    "analyze_function_dataflow",
    "chunk_asm_by_functions",
    "chunk_text",
    "extract_asm_label",
    "extract_asm_line_address",
    "extract_cpp_outline",
    "find_asm_symbol_line",
    "find_cpp_definition",
    "generate_c_skeleton",
    "get_hardware_defs",
    "infer_function_signature",
    "is_valid_identifier",
    "normalize_address",
    "shannon_entropy",
]
