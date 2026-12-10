from flask import Flask, jsonify, render_template, request, Response
from dpi_engine import generate_live_packet_burst
from sdwan_router import evaluate_sdwan_steering
from zerotrust_compiler import compile_zerotrust_policies

app = Flask(__name__)


@app.route("/")
def index():
    return render_template("warroom.html")


@app.route("/api/telemetry", methods=["GET"])
def api_telemetry():
    attack_mode = request.args.get("attack", "false").lower() == "true"
    degrade_wan1 = request.args.get("degrade_wan1", "false").lower() == "true"

    packets = generate_live_packet_burst(attack_mode=attack_mode)
    sdwan = evaluate_sdwan_steering(degrade_indosat=degrade_wan1)
    zt = compile_zerotrust_policies()

    return jsonify({
        "packets": packets,
        "sdwan": sdwan,
        "zerotrust": zt
    })


@app.route("/api/export-zerotrust-bundle", methods=["GET"])
def export_zerotrust_bundle():
    zt = compile_zerotrust_policies()
    bundle = (
        "====================================================================\n"
        "ZERO-TRUST MULTI-VENDOR POLICY BUNDLE (FORTIGATE / MIKROTIK / MERAKI)\n"
        "====================================================================\n\n"
        + zt["fortigate"] + "\n\n"
        + zt["mikrotik"] + "\n\n"
        + "### Cisco Meraki L3 Firewall API Payload ###\n"
        + zt["meraki"]
    )
    return Response(
        bundle,
        mimetype="text/plain",
        headers={"Content-Disposition": "attachment;filename=zerotrust_multivendor_policies.txt"}
    )


if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5002)
