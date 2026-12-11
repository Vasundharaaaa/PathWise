"""Interactive Plotly visualisations for identity relationship graphs."""
import networkx as nx
import plotly.graph_objects as go

from src.styles import COLORS, ENTITY, FONT_SANS, severity_color


def create_attack_graph(graph, compromised_identity=None, highlighted_edges=None,
                        removed_edges=None, height=600):
    """Render a directed graph; optionally highlight attack or removed edges."""
    highlighted_edges = set(highlighted_edges or [])
    removed_edges = set(removed_edges or [])
    positions = nx.spring_layout(graph, seed=42, k=1.4, iterations=100)
    fig = go.Figure()
    for source, target, attributes in graph.edges(data=True):
        x0, y0 = positions[source]
        x1, y1 = positions[target]
        edge = (source, target)
        if edge in removed_edges:
            color, width = "#FF657A", 3.2
        elif edge in highlighted_edges:
            color, width = "#F5B84B", 2.8
        else:
            color, width = "#343B4A", 1.4
        fig.add_trace(go.Scatter(
            x=[x0, x1], y=[y0, y1], mode="lines",
            line=dict(color=color, width=width),
            hoverinfo="text",
            text=[f"{graph.nodes[source].get('name', source)} → {graph.nodes[target].get('name', target)}<br>"
                  f"Permission: {attributes.get('permission', 'relationship')}<br>"
                  f"Disruption cost: {attributes.get('remediation_cost', 'default')}"] * 2,
            showlegend=False,
        ))
        fig.add_annotation(x=x1, y=y1, ax=x0, ay=y0, xref="x", yref="y", axref="x", ayref="y",
                           showarrow=True, arrowhead=3, arrowsize=1, arrowwidth=1.2,
                           arrowcolor=color)

    node_categories = {
        "user": {"color": ENTITY["user"], "symbol": "circle", "label": "Users"},
        "service_account": {"color": ENTITY["service_account"], "symbol": "diamond", "label": "Service Accounts"},
        "role": {"color": ENTITY["role"], "symbol": "square", "label": "Roles"},
        "asset": {"color": ENTITY["asset"], "symbol": "hexagon", "label": "Assets by sensitivity"},
    }
    # Include custom identity types from uploaded datasets rather than silently
    # omitting them from the graph. Unknown types use the standard user styling.
    known_types = set(node_categories)
    custom_types = sorted({
        str(attrs.get("node_type", "user"))
        for _, attrs in graph.nodes(data=True)
        if str(attrs.get("node_type", "user")) not in known_types
    })
    for custom_type in custom_types:
        node_categories[custom_type] = {
            "color": ENTITY.get(custom_type, ENTITY.get("user", "#8B91A7")),
            "symbol": "circle",
            "label": custom_type.replace("_", " ").title(),
        }

    for node_type, style in node_categories.items():
        nodes = [n for n, attrs in graph.nodes(data=True) if str(attrs.get("node_type", "user")) == node_type]
        if not nodes: continue
        labels = [graph.nodes[n].get("name", n) for n in nodes]
        hover = []
        for node in nodes:
            attrs = graph.nodes[node]
            detail = f"Name: {attrs.get('name', node)}<br>ID: {node}<br>Type: {node_type}"
            if node_type == "asset": detail += f"<br>Sensitivity: {attrs.get('sensitivity', 'unknown')}"
            hover.append(detail)
        colors = [severity_color(graph.nodes[n].get("sensitivity", "")) if node_type == "asset"
                  else style["color"] for n in nodes]
        labels = [f"<b>{label}</b><br>compromised" if n == compromised_identity else label
                  for n, label in zip(nodes, labels)]
        fig.add_trace(go.Scatter(
            x=[positions[n][0] for n in nodes], y=[positions[n][1] for n in nodes],
            mode="markers+text", name=style["label"], text=labels, textposition="bottom center",
            textfont=dict(color=COLORS["text_2"], size=11), hovertext=hover, hoverinfo="text",
            marker=dict(color=colors, size=[27 if n == compromised_identity else 18 for n in nodes],
                        symbol=style["symbol"],
                        line=dict(color=["#FFFFFF" if n == compromised_identity else COLORS["bg"] for n in nodes],
                                  width=[3 if n == compromised_identity else 1.5 for n in nodes]))
        ))
    fig.update_layout(
        template="plotly_dark", paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
        height=height, margin=dict(l=10, r=10, t=36, b=10),
        font=dict(family=FONT_SANS, color=COLORS["text_2"]),
        legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="left", x=0,
                    font=dict(size=12), bgcolor="rgba(0,0,0,0)"),
        hoverlabel=dict(bgcolor=COLORS["raised"], bordercolor=COLORS["border_strong"],
                        font=dict(family=FONT_SANS, size=12, color=COLORS["text"])),
        xaxis=dict(visible=False), yaxis=dict(visible=False), showlegend=True,
    )
    return fig
