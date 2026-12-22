#pragma once
// Affine elliptic-curve arithmetic over F_p for puzzle check kind 2 (docs/puzzles-ec-check.md):
// y^2 = x^3 + a*x + b, with GMP integers. Not constant time: puzzle values are public.
#include "primechain_next/model.hpp"

#include <string>

namespace primechain::next::ec {

struct Point {
    Integer x, y;
    bool infinity{true};  // the point at infinity O
    bool operator==(const Point&) const = default;
};

struct Curve {
    Integer p, a, b;
};

inline Point affine(const Integer& x, const Integer& y) { return Point{x, y, false}; }
bool onCurve(const Curve& c, const Point& P);
Point add(const Curve& c, const Point& P, const Point& Q);
Point mul(const Curve& c, Integer k, Point P);  // k >= 0

}  // namespace primechain::next::ec

namespace primechain::next {
// The opening checks of a kind-2 spec beyond p's certificate (docs/puzzles-ec-check.md).
bool checkEcPuzzleSpec(const PuzzleSpec& spec, std::string& error);
// Whether an answer solves a puzzle, for either kind (the engine and the wallet use the same rule).
bool puzzleAnswerValid(const Puzzle& z, const Integer& answer, std::string& error);
}  // namespace primechain::next
